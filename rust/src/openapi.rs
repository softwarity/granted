use std::collections::BTreeMap;

use serde::Serialize;

use crate::spec::Spec;

/// How a route's specs read in an OpenAPI document. granted depends on no OpenAPI
/// library: copy it onto the operation you document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Description {
    /// The operation's `security`: its entries are alternatives (or), the roles of
    /// one entry are all required (and).
    /// `or([has_role("A"), and([has_role("B"), has_role("C")])])` gives
    /// `[{bearer: [A]}, {bearer: [B, C]}]`. A branch with no role gives
    /// `{bearer: []}`, an authenticated caller; [`is_true`](crate::is_true) gives
    /// `{}`, an anonymous one. `None` when no caller passes
    /// ([`is_false`](crate::is_false)): an empty `security` would mean "open".
    pub security: Option<Vec<BTreeMap<String, Vec<String>>>>,
    /// The description of the `403` response, the rule in clear:
    /// `Forbidden unless: hasRole(A) or (hasRole(B) and hasRole(C))`. `None` when
    /// an anonymous caller gets through anyway: there is no 403 to document.
    pub forbidden: Option<String>,
}

/// Describes the specs given to [`Granted::require`](crate::Granted::require)
/// under the security scheme named `scheme`, the name your document's
/// `components.securitySchemes` declares (`bearer`, usually).
///
/// ```
/// use granted::{describe, has_role};
///
/// let d = describe("bearer", &[has_role("ADMIN")]);
/// assert_eq!(d.forbidden.as_deref(), Some("Forbidden unless: hasRole(ADMIN)"));
/// ```
pub fn describe(scheme: &str, specs: &[Spec]) -> Description {
    let mut seen: Vec<Alternative> = Vec::new();
    for alternative in and_alternatives(specs) {
        if !seen.contains(&alternative) {
            seen.push(alternative);
        }
    }
    let anonymous = seen.contains(&None);
    let entry = |roles: Alternative| roles.map(|r| (scheme.to_owned(), r)).into_iter().collect();
    let security: Vec<_> = seen.into_iter().map(entry).collect();
    Description {
        security: (!security.is_empty()).then_some(security),
        forbidden: (!anonymous).then(|| format!("Forbidden unless: {}", join_labels(specs, "and"))),
    }
}

/// The roles one way through a rule requires; `None` for an anonymous caller,
/// empty for an authenticated one.
pub(crate) type Alternative = Option<Vec<String>>;

pub(crate) struct SpecDescription {
    pub alternatives: Vec<Alternative>,
    pub label: String,
    /// Combines several specs: wrapped in parentheses inside another combination.
    pub compound: bool,
}

fn alternatives_of(spec: &Spec) -> Vec<Alternative> {
    match &spec.description {
        Some(description) => description.alternatives.clone(),
        None => vec![Some(vec![])],
    }
}

pub(crate) fn join_labels(specs: &[Spec], operator: &str) -> String {
    let label = |spec: &Spec| match &spec.description {
        Some(d) if d.compound && specs.len() > 1 => format!("({})", d.label),
        Some(d) => d.label.clone(),
        None => spec.id().to_owned(),
    };
    let labels: Vec<String> = specs.iter().map(label).collect();
    labels.join(&format!(" {operator} "))
}

/// Every alternative of each spec with every alternative of the others.
pub(crate) fn and_alternatives(specs: &[Spec]) -> Vec<Alternative> {
    specs.iter().fold(vec![None], |combined, spec| {
        let right = alternatives_of(spec);
        let pairs = combined
            .iter()
            .flat_map(|l| right.iter().map(move |r| merge(l, r)));
        pairs.collect()
    })
}

fn merge(left: &Alternative, right: &Alternative) -> Alternative {
    let (Some(left), Some(right)) = (left, right) else {
        return left.clone().or_else(|| right.clone());
    };
    let mut merged = left.clone();
    for role in right {
        if !merged.contains(role) {
            merged.push(role.clone());
        }
    }
    Some(merged)
}

pub(crate) fn or_alternatives(specs: &[Spec]) -> Vec<Alternative> {
    specs.iter().flat_map(alternatives_of).collect()
}
