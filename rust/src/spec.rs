use std::fmt;
use std::sync::Arc;

use axum::http::request::Parts;
use serde_json::Value;

use crate::caller::Caller;
use crate::claim::ClaimType;
use crate::openapi::{self, Alternative, SpecDescription};
use crate::roles::resolve_path;

/// The request a rule looks at.
pub struct RequestInfo<'a> {
    pub(crate) parts: &'a Parts,
    pub(crate) params: &'a [(String, String)],
    pub(crate) body: Option<&'a Value>,
}

impl RequestInfo<'_> {
    /// The method, the URI, the headers and the extensions.
    pub fn parts(&self) -> &Parts {
        self.parts
    }

    /// The path parameter `name` (`/users/{name}`), decoded; `None` when empty.
    pub fn param(&self, name: &str) -> Option<&str> {
        let (_, value) = self.params.iter().find(|(key, _)| key == name)?;
        (!value.is_empty()).then_some(value)
    }

    /// The first query-string parameter `name`, decoded.
    pub fn query(&self, name: &str) -> Option<String> {
        form_urlencoded::parse(self.parts.uri.query()?.as_bytes())
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.into_owned())
    }

    /// The JSON body, for a spec that [reads it](Spec::reading_body); `None` when
    /// it isn't JSON or is larger than 1 MiB.
    pub fn body(&self) -> Option<&Value> {
        self.body
    }

    fn value(&self, from: Source, field: &str) -> Option<String> {
        match from {
            Source::Param => self.param(field).map(str::to_owned),
            Source::Query => self.query(field),
            Source::Body => resolve_path(self.body?, field)?.as_str().map(str::to_owned),
        }
    }
}

type Check = dyn Fn(&RequestInfo<'_>, &Caller) -> bool + Send + Sync;

/// A rule a route requires of its caller. Build one with [`has_role`],
/// [`is_user`]..., combine them with [`and`], [`or`], [`not`], or write your own
/// with [`Spec::new`].
#[derive(Clone)]
pub struct Spec {
    id: Arc<str>,
    check: Arc<Check>,
    reads_body: bool,
    /// How [`describe`](crate::describe) reads the rule; `None` for a spec built
    /// by hand, which reads as an authenticated caller, labelled by its id.
    pub(crate) description: Option<Arc<SpecDescription>>,
}

impl Spec {
    /// A rule of your own. `id` names it in a refusal, like `hasRole(ADMIN)`.
    ///
    /// ```
    /// use granted::Spec;
    ///
    /// fn has_scope(scope: &'static str) -> Spec {
    ///     Spec::new(format!("hasScope({scope})"), move |_, caller| {
    ///         caller.claims::<String>("scope").iter().any(|held| held == scope)
    ///     })
    /// }
    /// ```
    pub fn new(
        id: impl Into<String>,
        check: impl Fn(&RequestInfo<'_>, &Caller) -> bool + Send + Sync + 'static,
    ) -> Self {
        Self {
            id: id.into().into(),
            check: Arc::new(check),
            reads_body: false,
            description: None,
        }
    }

    /// Gives the rule the JSON body, in [`RequestInfo::body`]. The handler still
    /// reads it whole.
    pub fn reading_body(self) -> Self {
        self.with_body(true)
    }

    /// What names the rule in a refusal.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Whether `caller` satisfies the rule.
    pub fn check(&self, request: &RequestInfo<'_>, caller: &Caller) -> bool {
        (self.check)(request, caller)
    }

    pub(crate) fn reads_body(&self) -> bool {
        self.reads_body
    }

    fn with_body(mut self, reads_body: bool) -> Self {
        self.reads_body = reads_body;
        self
    }

    fn described(mut self, alternatives: Vec<Alternative>, label: String, compound: bool) -> Self {
        self.description = Some(Arc::new(SpecDescription {
            alternatives,
            label,
            compound,
        }));
        self
    }
}

impl fmt::Debug for Spec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Spec({})", self.id)
    }
}

/// One spec, or several that must all pass.
pub trait IntoSpecs {
    /// The specs.
    fn into_specs(self) -> Vec<Spec>;
}

impl IntoSpecs for Spec {
    fn into_specs(self) -> Vec<Spec> {
        vec![self]
    }
}

impl IntoSpecs for Vec<Spec> {
    fn into_specs(self) -> Vec<Spec> {
        self
    }
}

impl IntoSpecs for &[Spec] {
    fn into_specs(self) -> Vec<Spec> {
        self.to_vec()
    }
}

impl<const N: usize> IntoSpecs for [Spec; N] {
    fn into_specs(self) -> Vec<Spec> {
        self.into()
    }
}

fn combined(
    operator: &str,
    specs: Vec<Spec>,
    alternatives: Vec<Alternative>,
    check: impl Fn(&[Spec], &RequestInfo<'_>, &Caller) -> bool + Send + Sync + 'static,
) -> Spec {
    let ids: Vec<&str> = specs.iter().map(Spec::id).collect();
    let id = format!("{operator}({})", ids.join(","));
    let label = openapi::join_labels(&specs, operator);
    let compound = specs.len() > 1;
    let reads_body = specs.iter().any(Spec::reads_body);
    Spec::new(id, move |r, c| check(&specs, r, c))
        .described(alternatives, label, compound)
        .with_body(reads_body)
}

/// Passes when every spec passes.
pub fn and(specs: impl IntoSpecs) -> Spec {
    let specs = specs.into_specs();
    let alternatives = openapi::and_alternatives(&specs);
    combined("and", specs, alternatives, |specs, r, c| {
        specs.iter().all(|spec| spec.check(r, c))
    })
}

/// Passes when at least one spec passes.
pub fn or(specs: impl IntoSpecs) -> Spec {
    let specs = specs.into_specs();
    let alternatives = openapi::or_alternatives(&specs);
    combined("or", specs, alternatives, |specs, r, c| {
        specs.iter().any(|spec| spec.check(r, c))
    })
}

/// Passes when `spec` fails.
pub fn not(spec: Spec) -> Spec {
    let id = format!("not({})", spec.id);
    let label = format!(
        "not({})",
        openapi::join_labels(std::slice::from_ref(&spec), "and")
    );
    let reads_body = spec.reads_body;
    Spec::new(id, move |r, c| !spec.check(r, c))
        // Not of a role is no role to grant: an authenticated caller.
        .described(vec![Some(vec![])], label, false)
        .with_body(reads_body)
}

/// Always passes.
pub fn is_true() -> Spec {
    Spec::new("isTrue()", |_, _| true).described(vec![None], "isTrue()".into(), false)
}

/// Never passes.
pub fn is_false() -> Spec {
    Spec::new("isFalse()", |_, _| false).described(vec![], "isFalse()".into(), false)
}

/// Passes when the caller holds `role`, after the hierarchy.
pub fn has_role(role: impl Into<String>) -> Spec {
    let role = role.into();
    let id = format!("hasRole({role})");
    let alternatives = vec![Some(vec![role.clone()])];
    Spec::new(id.clone(), move |_, c| c.has_role(&role)).described(alternatives, id, false)
}

/// Passes when something identified the caller.
pub fn is_authenticated() -> Spec {
    Spec::new("isAuthenticated()", |_, c| c.is_authenticated())
}

/// Where [`is_user`] and [`is_tenant`] read the value they compare.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// A path parameter: `/users/{id}`.
    Param,
    /// A query-string parameter.
    Query,
    /// A field of a JSON body, by dotted path (`customer.id`). The handler still
    /// reads the body whole.
    Body,
}

/// Passes when the request names the caller: the value at `field` is its
/// username. A caller only touches its own records.
pub fn is_user(from: Source, field: impl Into<String>) -> Spec {
    let field = field.into();
    Spec::new(format!("isUser({from:?}, {field})"), move |r, c| {
        r.value(from, &field).as_deref() == Some(c.username())
    })
    .with_body(from == Source::Body)
}

/// Passes when the value at `field` is the caller's tenant: a user of tenant A
/// calling `/tenants/B/...` is refused, and so is a caller without a tenant.
pub fn is_tenant(from: Source, field: impl Into<String>) -> Spec {
    let field = field.into();
    Spec::new(format!("isTenant({from:?}, {field})"), move |r, c| {
        c.tenant().is_some() && r.value(from, &field).as_deref() == c.tenant()
    })
    .with_body(from == Source::Body)
}

/// Passes when the caller has the claim `name`, of type `T`. The refusal names
/// the claim, never its value.
pub fn has_claim<T: ClaimType>(name: impl Into<String>) -> Spec {
    let name = name.into();
    Spec::new(format!("hasClaim({name})"), move |_, c| {
        c.claim::<T>(&name).is_some()
    })
}

/// Passes when the caller has the list claim `name` with at least one element of
/// type `T`.
pub fn has_claims<T: ClaimType>(name: impl Into<String>) -> Spec {
    let name = name.into();
    Spec::new(format!("hasClaims({name})"), move |_, c| {
        !c.claims::<T>(&name).is_empty()
    })
}
