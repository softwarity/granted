use std::convert::Infallible;
use std::fmt;
use std::future::{Future, ready};
use std::pin::Pin;
use std::sync::Arc;

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use serde_json::Value;

use crate::claim::{self, ClaimType};

/// The username of a caller nothing identified.
pub const ANONYMOUS: &str = "anonymous";

type ClaimFn = dyn Fn(&str) -> Option<Value> + Send + Sync;

/// Where a [`Principal`]'s other attributes are read: a function from a name to
/// the value as found.
#[derive(Clone, Default)]
pub struct Claims(Option<Arc<ClaimFn>>);

impl Claims {
    /// Claims read by `f`.
    pub fn new(f: impl Fn(&str) -> Option<Value> + Send + Sync + 'static) -> Self {
        Self(Some(Arc::new(f)))
    }

    fn get(&self, name: &str) -> Option<Value> {
        self.0.as_ref().and_then(|f| f(name))
    }
}

impl fmt::Debug for Claims {
    // Never the values: they come from the caller's token or headers.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Claims(..)")
    }
}

/// The caller as a [`Provider`] read it, before the role hierarchy and the known
/// roles are applied.
#[derive(Clone, Debug, Default)]
pub struct Principal {
    /// Empty for a caller nothing identified: it then reads as [`ANONYMOUS`].
    pub username: String,
    /// The roles as the provider found them.
    pub roles: Vec<String>,
    /// The tenant, when the caller has one.
    pub tenant: Option<String>,
    /// Bypassed callers pass every [`Granted::require`](crate::Granted::require)
    /// without its specs being evaluated - a trusted service account. Set it only
    /// from what the provider verified, never from a claim alone.
    pub bypassed: bool,
    /// Any other attribute of the caller. [`Caller::claim`] and
    /// [`Caller::claims`] convert what it returns.
    pub claims: Claims,
}

/// What [`Provider::resolve`] returns.
pub type ProviderFuture<'a> = Pin<Box<dyn Future<Output = Principal> + Send + 'a>>;

/// Reads the caller from a request. It never fails: a caller it can't identify -
/// no token, an invalid one - is anonymous, and it is up to the specs to refuse
/// it.
pub trait Provider: Send + Sync + 'static {
    /// The caller of the request.
    fn resolve<'a>(&'a self, request: &'a Parts) -> ProviderFuture<'a>;
}

impl<P: Provider + ?Sized> Provider for Arc<P> {
    fn resolve<'a>(&'a self, request: &'a Parts) -> ProviderFuture<'a> {
        (**self).resolve(request)
    }
}

/// Adapts a function to a [`Provider`]. For one that awaits, implement the trait.
pub fn provider_fn<F>(f: F) -> impl Provider
where
    F: Fn(&Parts) -> Principal + Send + Sync + 'static,
{
    struct ProviderFn<F>(F);
    impl<F: Fn(&Parts) -> Principal + Send + Sync + 'static> Provider for ProviderFn<F> {
        fn resolve<'a>(&'a self, request: &'a Parts) -> ProviderFuture<'a> {
            Box::pin(ready((self.0)(request)))
        }
    }
    ProviderFn(f)
}

/// The caller of a request, as the specs see it. A handler takes it as an
/// argument; it is anonymous on a route that neither
/// [`Granted::middleware`](crate::Granted::middleware) nor
/// [`Granted::require`](crate::Granted::require) covers.
///
/// ```
/// use granted::Caller;
///
/// async fn orders(caller: Caller) -> String {
///     let territories: Vec<String> = caller.claims("territories");
///     format!("{} sells in {territories:?}", caller.username())
/// }
/// ```
#[derive(Clone, Debug)]
pub struct Caller(Arc<Principal>);

impl Caller {
    /// `principal`, once its roles went through the hierarchy and the known roles.
    pub(crate) fn new(mut principal: Principal) -> Self {
        if principal.username.is_empty() {
            principal.username = ANONYMOUS.to_owned();
        }
        principal.tenant = principal.tenant.filter(|tenant| !tenant.is_empty());
        Self(Arc::new(principal))
    }

    /// The username, [`ANONYMOUS`] when nothing identified the caller.
    pub fn username(&self) -> &str {
        &self.0.username
    }

    /// The roles after the hierarchy and the known roles: the ones the specs see.
    pub fn roles(&self) -> &[String] {
        &self.0.roles
    }

    /// The tenant. Roles decide which actions are allowed; the tenant scopes
    /// which data they touch (a `WHERE tenant_id = $1`).
    pub fn tenant(&self) -> Option<&str> {
        self.0.tenant.as_deref()
    }

    /// Whether the caller passes every rule: see [`Principal::bypassed`].
    pub fn bypassed(&self) -> bool {
        self.0.bypassed
    }

    /// Whether something identified the caller.
    pub fn is_authenticated(&self) -> bool {
        self.0.username != ANONYMOUS
    }

    /// Whether the caller holds `role`, after the hierarchy.
    pub fn has_role(&self, role: &str) -> bool {
        self.0.roles.iter().any(|held| held == role)
    }

    /// The claim `name` as found: a value of the verified JWT (dotted paths for
    /// nested claims, `realm_access.territories`), or the header of that name with
    /// the header provider - never a header when the identity comes from a JWT.
    pub fn raw_claim(&self, name: &str) -> Option<Value> {
        self.0.claims.get(name)
    }

    /// The claim `name` converted to `T`. A string is converted strictly:
    /// `"5000"` is a number, `"true"` / `"false"` a boolean. A value of another
    /// type - a list where one value is expected included - reads as `None`, with
    /// a warning naming the claim, never its value.
    pub fn claim<T: ClaimType>(&self, name: &str) -> Option<T> {
        claim::one(self.raw_claim(name)?, name)
    }

    /// The list claim `name`, each element converted to `T`. A string is parsed:
    /// a JSON array (`["FR","GP"]`) or a comma-separated list (`FR, GP`); a single
    /// value is a list of one. The elements of another type are dropped, with a
    /// warning naming the claim, never the values. Empty when absent.
    pub fn claims<T: ClaimType>(&self, name: &str) -> Vec<T> {
        let raw = self.raw_claim(name);
        raw.map(|raw| claim::list(raw, name)).unwrap_or_default()
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Caller {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Infallible> {
        Ok(crate::layer::caller_in(&parts.extensions)
            .unwrap_or_else(|| Caller::new(Principal::default())))
    }
}
