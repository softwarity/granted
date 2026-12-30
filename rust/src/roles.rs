use std::collections::{HashMap, HashSet};

use serde_json::Value;

/// Expands `roles` with the roles they imply, transitively, then keeps only the
/// known ones when `known` is set. Expand first, filter second: list in `known`
/// the implied roles too.
pub(crate) fn resolve_roles(
    roles: Vec<String>,
    hierarchy: &HashMap<String, Vec<String>>,
    known: Option<&HashSet<String>>,
) -> Vec<String> {
    let (mut seen, mut resolved, mut stack) = (HashSet::new(), Vec::new(), Vec::new());
    let mut add = |role: &String, stack: &mut Vec<String>| {
        if seen.insert(role.clone()) {
            resolved.push(role.clone());
            stack.push(role.clone());
        }
    };
    for role in &roles {
        add(role, &mut stack);
    }
    while let Some(role) = stack.pop() {
        for implied in hierarchy.get(&role).into_iter().flatten() {
            add(implied, &mut stack);
        }
    }
    if let Some(known) = known {
        resolved.retain(|role| known.contains(role));
    }
    resolved
}

/// Reads a list carried by a string: a JSON array when it starts with `[`
/// (`None` when it doesn't parse), a comma-separated list otherwise.
pub(crate) fn parse_list(raw: &str) -> Option<Vec<Value>> {
    if raw.trim_start().starts_with('[') {
        return serde_json::from_str(raw).ok();
    }
    let items = raw
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty());
    Some(items.map(Value::from).collect())
}

/// The strings of a list claim - a JSON array, or a string parsed by
/// [`parse_list`] - dropping anything else.
pub(crate) fn strings_of(value: Option<&Value>) -> Vec<String> {
    let list = match value {
        Some(Value::Array(list)) => list.clone(),
        Some(Value::String(raw)) => parse_list(raw).unwrap_or_default(),
        _ => return Vec::new(),
    };
    list.into_iter()
        .filter_map(|item| match item {
            Value::String(s) if !s.is_empty() => Some(s),
            _ => None,
        })
        .collect()
}

/// Reads a dotted path (`realm_access.roles`) in decoded JSON.
pub(crate) fn resolve_path<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
    if path.is_empty() {
        return None;
    }
    path.split('.')
        .try_fold(value, |value, key| value.as_object()?.get(key))
}
