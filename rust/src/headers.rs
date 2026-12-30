use std::future::ready;

use axum::http::HeaderMap;
use axum::http::request::Parts;
use serde_json::Value;

use crate::caller::{Claims, Principal, Provider, ProviderFuture};
use crate::roles::{parse_list, strings_of};

/// Reads the caller from the HTTP headers a gateway forwards once it has
/// authenticated the caller. Nothing is verified here: the service must not be
/// reachable except through that gateway, which must strip these headers from
/// inbound requests.
///
/// The default reads `username`, `roles` and `tenant`. The roles header is a JSON
/// array (`["ADMIN","USER"]`) when it starts with `[`, a comma-separated list
/// (`ADMIN, USER`) otherwise. A claim is the header of the same name.
#[derive(Clone, Debug)]
pub struct HeaderProvider {
    username: String,
    roles: String,
    tenant: String,
}

impl Default for HeaderProvider {
    fn default() -> Self {
        Self {
            username: "username".into(),
            roles: "roles".into(),
            tenant: "tenant".into(),
        }
    }
}

impl HeaderProvider {
    /// The provider with its default header names.
    pub fn new() -> Self {
        Self::default()
    }

    /// The header carrying the username.
    pub fn username_header(mut self, name: impl Into<String>) -> Self {
        self.username = name.into();
        self
    }

    /// The header carrying the roles.
    pub fn roles_header(mut self, name: impl Into<String>) -> Self {
        self.roles = name.into();
        self
    }

    /// The header carrying the tenant.
    pub fn tenant_header(mut self, name: impl Into<String>) -> Self {
        self.tenant = name.into();
        self
    }
}

/// The first header `name`, when it is there, not empty, and UTF-8.
pub(crate) fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let value = std::str::from_utf8(headers.get(name)?.as_bytes()).ok()?;
    (!value.is_empty()).then_some(value)
}

impl Provider for HeaderProvider {
    fn resolve<'a>(&'a self, request: &'a Parts) -> ProviderFuture<'a> {
        let headers = &request.headers;
        let roles = header(headers, &self.roles).unwrap_or_default();
        if parse_list(roles).is_none() {
            // Never the value: it comes from the request.
            tracing::warn!("roles header is not a JSON array: no roles read");
        }
        let all = headers.clone();
        Box::pin(ready(Principal {
            username: header(headers, &self.username)
                .unwrap_or_default()
                .to_owned(),
            roles: strings_of(Some(&Value::from(roles))),
            tenant: header(headers, &self.tenant).map(str::to_owned),
            bypassed: false,
            claims: Claims::new(move |name| header(&all, name).map(Value::from)),
        }))
    }
}
