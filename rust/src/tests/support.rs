use std::cell::RefCell;
use std::io;
use std::sync::{Arc, Mutex, Once};

use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::http::StatusCode;
use axum::routing::any;
use axum::{Json, Router};
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::{Caller, Granted, GrantedLayer};

thread_local! {
    static LOGGED: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// What the test's thread logs, for a test to check what was - and wasn't -
/// logged. Without timestamps: a test looking for a value that must not be there
/// doesn't trip on the digits of the time.
///
/// One subscriber for the whole process, writing to the thread that logs, and
/// not one per test: `tracing` remembers for everyone whether a log call
/// interests somebody, and may ask that of the first thread to reach it. A
/// parallel test without a subscriber would answer no, and silence that call
/// for the test which captures it.
pub struct Logs(());

struct ThisThread;

impl io::Write for ThisThread {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        LOGGED.with_borrow_mut(|logged| logged.extend_from_slice(bytes));
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Logs {
    pub fn capture() -> Self {
        static SUBSCRIBER: Once = Once::new();
        SUBSCRIBER.call_once(|| {
            tracing_subscriber::fmt()
                .with_writer(|| ThisThread)
                .with_ansi(false)
                .without_time()
                .init();
            // Forgets the answers given before the subscriber was in place.
            tracing_core::callsite::rebuild_interest_cache();
        });
        let logs = Self(());
        logs.take();
        logs
    }

    /// What was logged since the last call.
    pub fn take(&self) -> String {
        String::from_utf8(LOGGED.take()).unwrap()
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
