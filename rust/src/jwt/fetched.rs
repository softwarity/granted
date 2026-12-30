use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::watch;

/// The cache age, the minimum delay between two fetches, and the timeout of a fetch.
#[derive(Clone, Copy)]
pub(super) struct FetchPolicy {
    pub max_age: Duration,
    pub cooldown: Duration,
    pub timeout: Duration,
}

/// The time, which a test moves by hand to cross a cooldown or a cache age
/// without waiting.
#[derive(Clone, Default)]
pub(crate) struct Clock {
    #[cfg(test)]
    pub skew: Arc<Mutex<Duration>>,
}

impl Clock {
    fn now(&self) -> Instant {
        #[cfg(test)]
        return Instant::now() + *lock(&self.skew);
        #[cfg(not(test))]
        Instant::now()
    }
}

pub(super) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(super) type Loading<T> = Pin<Box<dyn Future<Output = Result<T, String>> + Send>>;

/// A value read over HTTP: cached, re-fetched once older than `max_age` or when
/// forced - but never twice within `cooldown`. A failed fetch keeps the last
/// known value, so an identity provider's outage doesn't turn every caller
/// anonymous. Concurrent requests share one fetch.
pub(super) struct Fetched<T> {
    policy: FetchPolicy,
    clock: Clock,
    load: Box<dyn Fn() -> Loading<T> + Send + Sync>,
    failure: Box<dyn Fn() -> String + Send + Sync>,
    state: Mutex<State<T>>,
}

struct State<T> {
    value: Option<Arc<T>>,
    generation: u64,
    fetched_at: Option<Instant>,
    attempted_at: Option<Instant>,
    /// Closed once the fetch under way ends.
    pending: Option<watch::Receiver<()>>,
    /// Why the last fetch failed; `None` once one succeeds.
    error: Option<String>,
}

impl<T: Send + Sync + 'static> Fetched<T> {
    pub fn new(
        policy: FetchPolicy,
        clock: Clock,
        load: impl Fn() -> Loading<T> + Send + Sync + 'static,
        failure: impl Fn() -> String + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            policy,
            clock,
            load: Box::new(load),
            failure: Box::new(failure),
            state: Mutex::new(State {
                value: None,
                generation: 0,
                fetched_at: None,
                attempted_at: None,
                pending: None,
                error: None,
            }),
        })
    }

    /// The value and its generation: a generation that didn't change means
    /// nothing new was fetched.
    pub async fn get(self: &Arc<Self>, force: bool) -> (Option<Arc<T>>, u64) {
        let mut pending = {
            let mut state = lock(&self.state);
            let now = self.clock.now();
            let within = |at: Option<Instant>, delay| {
                at.is_some_and(|at| now.saturating_duration_since(at) < delay)
            };
            if within(state.fetched_at, self.policy.max_age) && !force {
                return (state.value.clone(), state.generation);
            }
            // A closed one is a fetch that ended without a result: it panicked,
            // or its runtime stopped.
            let running = state.pending.clone().filter(|p| p.has_changed().is_ok());
            match running {
                Some(pending) => pending,
                None if within(state.attempted_at, self.policy.cooldown) => {
                    return (state.value.clone(), state.generation);
                }
                None => {
                    state.attempted_at = Some(now);
                    let (done, pending) = watch::channel(());
                    state.pending = Some(pending.clone());
                    // Its own task: the fetch is shared, and one caller leaving
                    // mustn't cancel it for the others.
                    let this = Arc::clone(self);
                    tokio::spawn(async move {
                        this.fetch().await;
                        drop(done);
                    });
                    pending
                }
            }
        };
        // An error is the sender dropped: the fetch is over.
        let _ = pending.changed().await;
        let state = lock(&self.state);
        (state.value.clone(), state.generation)
    }

    async fn fetch(&self) {
        let loaded = tokio::time::timeout(self.policy.timeout, (self.load)()).await;
        let result = loaded.unwrap_or_else(|_| Err("timeout".to_owned()));
        let mut state = lock(&self.state);
        match result {
            Ok(value) => {
                state.value = Some(Arc::new(value));
                state.generation += 1;
                state.fetched_at = Some(self.clock.now());
                state.error = None;
            }
            Err(error) => {
                tracing::warn!("{}: {error}", (self.failure)());
                state.error = Some(error);
            }
        }
        state.pending = None;
    }

    /// Why the last fetch failed, `None` once one succeeds.
    pub fn error(&self) -> Option<String> {
        lock(&self.state).error.clone()
    }

    /// Makes the next `get` fetch, cooldown or not: its URL changed. The last
    /// known value stays until then.
    pub fn expire(&self) {
        let mut state = lock(&self.state);
        state.fetched_at = None;
        state.attempted_at = None;
    }
}
