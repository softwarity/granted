//! Decide, route by route, who may call an [axum] service.
//!
//! Something in front of the service - a gateway, an identity provider - has
//! authenticated the caller and passes the identity on, as HTTP headers or as a
//! signed JWT. A [`Provider`] reads it, [`Granted::require`] checks what a route
//! requires, and the handler takes the [`Caller`] as an argument.
//!
//! ```
//! use axum::{Router, routing::{get, patch}};
//! use granted::{Caller, Granted, Source::Param, has_role, is_user, or};
//!
//! async fn reports(caller: Caller) -> String {
//!     format!("hello {}", caller.username())
//! }
//! async fn update() {}
//!
//! let granted = Granted::default(); // the caller from the username, roles and tenant headers
//! let app: Router = Router::new()
//!     .route("/reports", get(reports).layer(granted.require(has_role("ADMIN"))))
//!     .route("/users/{id}", patch(update).layer(granted.require(
//!         or([has_role("ADMIN"), is_user(Param, "id")]),
//!     )))
//!     .layer(granted.middleware());
//! ```
//!
//! It is the Rust implementation of [softwarity/granted]: the NestJS, Quarkus
//! and Go ones read the caller and decide the same way.
//!
//! [axum]: https://docs.rs/axum
//! [softwarity/granted]: https://github.com/softwarity/granted

mod caller;
mod claim;
mod headers;
#[cfg(feature = "jwt")]
mod jwt;
mod layer;
mod openapi;
mod roles;
mod spec;

#[cfg(test)]
mod tests;

/// The README's examples compile and run.
#[cfg(all(doctest, feature = "jwt"))]
#[doc = include_str!("../README.md")]
struct Readme;

pub use caller::{ANONYMOUS, Caller, Claims, Principal, Provider, ProviderFuture, provider_fn};
pub use claim::ClaimType;
pub use headers::HeaderProvider;
#[cfg(feature = "jwt")]
pub use jwt::{
    Algorithm, Audience, ClaimMapping, ConfigError, JwtProvider, JwtProviderBuilder, NotReady,
    OpenIdProvider,
};
pub use layer::{Denial, Granted, GrantedBuilder, GrantedLayer, GrantedService};
pub use openapi::{Description, describe};
/// The regular expressions of [`Audience::matching`].
#[cfg(feature = "jwt")]
pub use regex::Regex;
/// The HTTP client of [`JwtProviderBuilder::http_client`].
#[cfg(feature = "jwt")]
pub use reqwest::Client as HttpClient;
pub use spec::{
    IntoSpecs, RequestInfo, Source, Spec, and, has_claim, has_claims, has_role, is_authenticated,
    is_false, is_tenant, is_true, is_user, not, or,
};
