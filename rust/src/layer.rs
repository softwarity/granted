use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::body::Body;
use axum::extract::{FromRequestParts, RawPathParams, Request};
use axum::http::request::Parts;
use axum::http::{Extensions, StatusCode, header};
use axum::response::{IntoResponse, Response};
use futures_util::{StreamExt, stream};
use http_body_util::{BodyExt, BodyStream, StreamBody};
use serde_json::Value;
use tower_layer::Layer;
use tower_service::Service;

use crate::caller::{Caller, Provider};
use crate::headers::HeaderProvider;
use crate::roles::resolve_roles;
use crate::spec::{IntoSpecs, RequestInfo, Spec};

/// Reads the caller of each request and enforces the specs of each route. Cheap
/// to clone. The default reads the caller from the `username`, `roles` and
/// `tenant` headers a gateway sets: see [`HeaderProvider`].
#[derive(Clone)]
pub struct Granted(Arc<Inner>);

type OnDenied = dyn Fn(&Parts, &Denial) -> Response + Send + Sync;

struct Inner {
    provider: Box<dyn Provider>,
    hierarchy: HashMap<String, Vec<String>>,
    known: Option<HashSet<String>>,
    disabled: bool,
    on_denied: Option<Box<OnDenied>>,
}

impl fmt::Debug for Granted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Granted(..)")
    }
}

impl Default for Granted {
    fn default() -> Self {
        Self::builder().build()
    }
}

/// Configures a [`Granted`]: see [`Granted::builder`].
pub struct GrantedBuilder(Inner);

impl GrantedBuilder {
    /// What reads the caller. Defaults to a [`HeaderProvider`].
    pub fn provider(mut self, provider: impl Provider) -> Self {
        self.0.provider = Box::new(provider);
        self
    }

    /// The roles each role implies, expanded transitively:
    /// `[("ADMIN", ["MANAGER"]), ("MANAGER", ["USER"])]` makes an `ADMIN` a
    /// `MANAGER` and a `USER`.
    pub fn role_hierarchy<R, I, S>(mut self, hierarchy: impl IntoIterator<Item = (R, I)>) -> Self
    where
        R: Into<String>,
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let entry = |(role, implied): (R, I)| {
            let implied = implied.into_iter().map(Into::into).collect();
            (role.into(), implied)
        };
        self.0.hierarchy = hierarchy.into_iter().map(entry).collect();
        self
    }

    /// Drops every role outside this list, after the hierarchy is expanded: a
    /// token carrying roles meant for other services doesn't pollute this one's
    /// view.
    pub fn known_roles<S: Into<String>>(mut self, roles: impl IntoIterator<Item = S>) -> Self {
        self.0.known = Some(roles.into_iter().map(Into::into).collect());
        self
    }

    /// Lets every request through: the specs are not evaluated. The caller is
    /// still read, for the handlers.
    pub fn disabled(mut self, disabled: bool) -> Self {
        self.0.disabled = disabled;
        self
    }

    /// Writes the refusal. Defaults to a bare 403 that tells the caller nothing
    /// about the rules. The refusal is logged before it is called, either way.
    pub fn on_denied(
        mut self,
        f: impl Fn(&Parts, &Denial) -> Response + Send + Sync + 'static,
    ) -> Self {
        self.0.on_denied = Some(Box::new(f));
        self
    }

    /// The configured [`Granted`].
    pub fn build(self) -> Granted {
        Granted(Arc::new(self.0))
    }
}

/// The caller a [`Granted`] put in a request, and which one did.
#[derive(Clone)]
struct Resolved {
    caller: Caller,
    owner: Granted,
}

pub(crate) fn caller_in(extensions: &Extensions) -> Option<Caller> {
    let resolved = extensions.get::<Resolved>()?;
    Some(resolved.caller.clone())
}

impl Granted {
    /// Starts configuring one.
    pub fn builder() -> GrantedBuilder {
        GrantedBuilder(Inner {
            provider: Box::new(HeaderProvider::default()),
            hierarchy: HashMap::new(),
            known: None,
            disabled: false,
            on_denied: None,
        })
    }

    /// Reads the caller of every request, for the handlers to take as a
    /// [`Caller`]. It checks nothing: [`Granted::require`] does, route by route.
    pub fn middleware(&self) -> GrantedLayer {
        self.require(Vec::new())
    }

    /// Lets only the callers satisfying every spec through; the others get a 403.
    /// Without [`Granted::middleware`] around, it reads the caller itself. A route
    /// without `require` is open.
    ///
    /// ```
    /// # use axum::{Router, routing::get};
    /// # use granted::{Granted, has_role, is_authenticated, not};
    /// # let granted = Granted::default();
    /// # async fn list() {}
    /// let rule = [is_authenticated(), not(has_role("SUSPENDED"))];
    /// let app: Router = Router::new().route("/reports", get(list).layer(granted.require(rule)));
    /// ```
    pub fn require(&self, specs: impl IntoSpecs) -> GrantedLayer {
        GrantedLayer {
            granted: self.clone(),
            specs: specs.into_specs().into(),
        }
    }

    /// The request's caller, read once: a request that went through this
    /// `Granted` already carries it.
    async fn caller(&self, parts: &mut Parts) -> Caller {
        if let Some(resolved) = parts.extensions.get::<Resolved>()
            && Arc::ptr_eq(&resolved.owner.0, &self.0)
        {
            return resolved.caller.clone();
        }
        let mut principal = self.0.provider.resolve(parts).await;
        principal.roles = resolve_roles(principal.roles, &self.0.hierarchy, self.0.known.as_ref());
        let caller = Caller::new(principal);
        parts.extensions.insert(Resolved {
            caller: caller.clone(),
            owner: self.clone(),
        });
        caller
    }

    /// The request to hand to the route, or the refusal.
    async fn admit(&self, request: Request, specs: &[Spec]) -> Result<Request, Response> {
        let (mut parts, mut body) = request.into_parts();
        let caller = self.caller(&mut parts).await;
        if self.0.disabled || specs.is_empty() || caller.bypassed() {
            return Ok(Request::from_parts(parts, body));
        }
        let params: Vec<(String, String)> =
            match RawPathParams::from_request_parts(&mut parts, &()).await {
                Ok(params) => params.iter().map(|(k, v)| (k.into(), v.into())).collect(),
                Err(_) => Vec::new(),
            };
        let mut json: Option<Option<Value>> = None;
        for spec in specs {
            // Read only once the specs before this one passed.
            if spec.reads_body() && json.is_none() {
                let (value, whole) = read_json(body).await;
                body = whole;
                json = Some(value);
            }
            let info = RequestInfo {
                parts: &parts,
                params: &params,
                body: json.as_ref().and_then(Option::as_ref),
            };
            if !spec.check(&info, &caller) {
                return Err(self.deny(&parts, spec, &caller));
            }
        }
        Ok(Request::from_parts(parts, body))
    }

    fn deny(&self, parts: &Parts, spec: &Spec, caller: &Caller) -> Response {
        let denial = Denial {
            spec: spec.id().to_owned(),
            username: caller.username().to_owned(),
            roles: caller.roles().to_vec(),
            tenant: caller.tenant().map(str::to_owned),
        };
        let (method, path) = (&parts.method, parts.uri.path());
        tracing::warn!(
            http.request.method = %method,
            url.path = path,
            denied.spec = denial.spec,
            denied.username = denial.username,
            denied.roles = denial.roles.join(","),
            denied.tenant = denial.tenant,
            "{method} {path} denied: {denial}"
        );
        if let Some(on_denied) = &self.0.on_denied {
            return on_denied(parts, &denial);
        }
        (
            StatusCode::FORBIDDEN,
            [(header::CONTENT_TYPE, "application/json")],
            r#"{"error":"Forbidden","message":"Forbidden resource","statusCode":403}"#,
        )
            .into_response()
    }
}

/// Bounds what a rule reads of a body: it doesn't buffer an upload.
const MAX_BODY: usize = 1 << 20;

/// The body as JSON, and the body whole again for the handler: what was read in
/// front of what wasn't, errors and trailers included.
async fn read_json(mut body: Body) -> (Option<Value>, Body) {
    let (mut frames, mut read, mut complete) = (Vec::new(), Vec::new(), true);
    while complete && let Some(frame) = body.frame().await {
        match &frame {
            Ok(frame) => {
                if let Some(data) = frame.data_ref() {
                    read.extend_from_slice(data);
                }
                complete = read.len() <= MAX_BODY;
            }
            Err(_) => complete = false,
        }
        frames.push(frame);
    }
    let json = if complete {
        serde_json::from_slice(&read).ok()
    } else {
        None
    };
    let whole = stream::iter(frames).chain(BodyStream::new(body));
    (json, Body::new(StreamBody::new(whole)))
}

/// Why a request was refused: the first spec that failed, and the caller it
/// failed for. Don't send it back to the caller - it tells an attacker what to
/// forge.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Denial {
    /// The id of the first spec that failed, `hasRole(ADMIN)`; an `and(...)` or an
    /// `or(...)` is reported whole.
    pub spec: String,
    /// The caller's username.
    pub username: String,
    /// The roles the spec was evaluated against: after the hierarchy and the known roles.
    pub roles: Vec<String>,
    /// The caller's tenant.
    pub tenant: Option<String>,
}

impl fmt::Display for Denial {
    /// `hasRole(ADMIN) not met by 'jdoe' (roles: USER; tenant: acme)`
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let roles = match self.roles.as_slice() {
            [] => "none".to_owned(),
            roles => roles.join(", "),
        };
        write!(
            f,
            "{} not met by '{}' (roles: {roles}",
            self.spec, self.username
        )?;
        if let Some(tenant) = &self.tenant {
            write!(f, "; tenant: {tenant}")?;
        }
        f.write_str(")")
    }
}

/// The [`Layer`] of [`Granted::middleware`] and [`Granted::require`].
#[derive(Clone, Debug)]
pub struct GrantedLayer {
    granted: Granted,
    specs: Arc<[Spec]>,
}

impl<S> Layer<S> for GrantedLayer {
    type Service = GrantedService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        GrantedService {
            inner,
            layer: self.clone(),
        }
    }
}

/// The service of a [`GrantedLayer`].
#[derive(Clone, Debug)]
pub struct GrantedService<S> {
    inner: S,
    layer: GrantedLayer,
}

impl<S> Service<Request> for GrantedService<S>
where
    S: Service<Request> + Clone + Send + 'static,
    S::Response: IntoResponse,
    S::Future: Send,
{
    type Response = Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Response, S::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), S::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: Request) -> Self::Future {
        // The service that was polled ready, not its clone.
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let layer = self.layer.clone();
        Box::pin(async move {
            match layer.granted.admit(request, &layer.specs).await {
                Ok(request) => inner.call(request).await.map(IntoResponse::into_response),
                Err(refusal) => Ok(refusal),
            }
        })
    }
}
