use std::io;
use std::sync::{Arc, Mutex};

use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::http::StatusCode;
use axum::routing::any;
use axum::{Json, Router};
use serde_json::{Value, json};
use tower::ServiceExt;
use tracing::subscriber::DefaultGuard;
use tracing_subscriber::fmt::MakeWriter;

use crate::{Caller, Granted, GrantedLayer};

/// What the test's thread logs, for a test to check what was - and wasn't -
/// logged. Without timestamps: a test looking for a value that must not be there
/// doesn't trip on the digits of the time.
pub struct Logs {
    text: Buffer,
    _guard: DefaultGuard,
}

#[derive(Clone, Default)]
struct Buffer(Arc<Mutex<Vec<u8>>>);

impl io::Write for Buffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl MakeWriter<'_> for Buffer {
    type Writer = Self;
    fn make_writer(&self) -> Self {
        self.clone()
    }
}

impl Logs {
    pub fn capture() -> Self {
        let text = Buffer::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(text.clone())
            .with_ansi(false)
            .without_time()
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        Self { text, _guard }
    }

    /// What was logged since the last call.
    pub fn take(&self) -> String {
        String::from_utf8(std::mem::take(&mut *self.text.0.lock().unwrap())).unwrap()
    }
}

pub fn request(method: &str, uri: &str, headers: &[(&str, &str)]) -> Request {
    let mut request = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    request.body(Body::empty()).unwrap()
}

pub fn get(headers: &[(&str, &str)]) -> Request {
    request("GET", "/", headers)
}

/// Answers the caller as the handler reads it.
pub async fn whoami(caller: Caller) -> Json<Value> {
    Json(
        json!({ "username": caller.username(), "roles": caller.roles(), "tenant": caller.tenant() }),
    )
}

/// `whoami` on every path, behind `layer`.
pub fn behind(layer: GrantedLayer) -> Router {
    Router::new().fallback(any(whoami).layer(layer))
}

pub async fn call(app: &Router, request: Request) -> (StatusCode, String) {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

pub async fn status(app: &Router, request: Request) -> u16 {
    call(app, request).await.0.as_u16()
}

/// The caller the handler sees, through the middleware.
pub async fn caller_of(granted: &Granted, request: Request) -> Caller {
    let seen = Arc::new(Mutex::new(None));
    let keep = Arc::clone(&seen);
    let handler = move |caller: Caller| async move {
        *keep.lock().unwrap() = Some(caller);
    };
    let app = Router::new()
        .fallback(any(handler))
        .layer(granted.middleware());
    call(&app, request).await;
    let caller = seen.lock().unwrap().take();
    caller.unwrap()
}

pub fn identity(caller: &Caller) -> (&str, Vec<&str>, Option<&str>) {
    let roles = caller.roles().iter().map(String::as_str).collect();
    (caller.username(), roles, caller.tenant())
}
