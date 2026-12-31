//! A request that finds its session's worker terminated, while the worker's
//! handle still waits for cleanup, must not be told the session is missing
//! when the session store still holds it.
use std::{
    collections::HashMap,
    future::Future,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use axum::{body::Body, http};
use futures_core::Stream;
use rmcp::{
    model::{
        ClientJsonRpcMessage, InitializeRequestParams, ServerCapabilities, ServerConfig,
        ServerJsonRpcMessage,
    },
    transport::streamable_http_server::{
        session::{
            local::{LocalSessionManager, LocalSessionManagerError},
            store::{SessionState, SessionStore, SessionStoreError},
            ServerSseMessage,
        },
        RestoreOutcome, SessionId, SessionManager, StreamableHttpServerConfig,
        StreamableHttpService,
    },
    ServerHandler,
};
use tokio::sync::{watch, Notify};

const SESSION: &str = "<redacted-session>";
const WAIT: Duration = Duration::from_secs(10);

/// Take one from `counter` if it is above zero, and say whether it was.
fn take_one(counter: &AtomicUsize) -> bool {
    let mut current = counter.load(Ordering::SeqCst);
    while current > 0 {
        match counter.compare_exchange(current, current - 1, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return true,
            Err(actual) => current = actual,
        }
    }
    false
}

struct Handler;

impl ServerHandler for Handler {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
    }
}

type StoreFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, SessionStoreError>> + Send + 'a>>;

#[derive(Default)]
struct MemoryStore {
    sessions: Mutex<HashMap<String, SessionState>>,
    loads: AtomicUsize,
    /// When set to N, the Nth load returns the session and then removes it,
    /// as if a DELETE finished right after that restore read the store.
    remove_after_load: AtomicUsize,
    /// When set to N, the Nth load finds the session expired and is held
    /// until `release_load`.
    expire_and_hold_load: AtomicUsize,
    load_held: Notify,
    release_load: Notify,
}

impl MemoryStore {
    fn has_session(&self) -> bool {
        self.sessions.lock().unwrap().contains_key(SESSION)
    }
}

impl SessionStore for MemoryStore {
    fn load<'a, 'b, 'c>(&'a self, id: &'b str) -> StoreFuture<'c, Option<SessionState>>
    where
        'a: 'c,
        'b: 'c,
        Self: 'c,
    {
        Box::pin(async move {
            let load = self.loads.fetch_add(1, Ordering::SeqCst) + 1;
            if load == self.expire_and_hold_load.load(Ordering::SeqCst) {
                self.sessions.lock().unwrap().remove(id);
                self.load_held.notify_one();
                self.release_load.notified().await;
            }
            let mut sessions = self.sessions.lock().unwrap();
            let state = sessions.get(id).cloned();
            if load == self.remove_after_load.load(Ordering::SeqCst) {
                sessions.remove(id);
            }
            Ok(state)
        })
    }

    fn store<'a, 'b, 'c, 'd>(&'a self, id: &'b str, state: &'c SessionState) -> StoreFuture<'d, ()>
    where
        'a: 'd,
        'b: 'd,
        'c: 'd,
        Self: 'd,
    {
        Box::pin(async move {
            self.sessions
                .lock()
                .unwrap()
                .insert(id.to_owned(), state.clone());
            Ok(())
        })
    }

    fn delete<'a, 'b, 'c>(&'a self, id: &'b str) -> StoreFuture<'c, ()>
    where
        'a: 'c,
        'b: 'c,
        Self: 'c,
    {
        Box::pin(async move {
            self.sessions.lock().unwrap().remove(id);
            Ok(())
        })
    }
}

/// A local session manager whose removal of a session is held until the
/// test opens the gate, so a terminated worker's handle stays listed.
struct DelayedCleanup {
    inner: LocalSessionManager,
    gate: watch::Sender<bool>,
    cleanup_started: Notify,
    has_session_calls: AtomicUsize,
    /// When set, the first lookup that finds the session gone signals
    /// `removal_seen` and waits for `resume` before it returns.
    pause_when_removed: AtomicBool,
    removal_seen: Notify,
    resume: Notify,
    restore_calls: AtomicUsize,
    /// When set to N, the Nth restore releases the held cleanup afterwards
    /// and waits until the dead worker's handle is gone.
    release_cleanup_after_restore: AtomicUsize,
    /// When set to N, the Nth and later `has_session` lookups never return.
    stall_has_session_from: AtomicUsize,
    /// When set to N, the Nth `has_session` lookup returns an error.
    fail_has_session_at: AtomicUsize,
    /// When set, the next lookup that succeeds signals `lookup_done` just
    /// before it returns. On the test's single-threaded runtime, the caller
    /// then runs on to its next await, which is joining a pending restore
    /// or DELETE, before the test task wakes.
    signal_next_lookup: AtomicBool,
    lookup_done: Notify,
    /// Number of stream requests left that fail as if the worker were gone,
    /// although it is live.
    failing_streams: AtomicUsize,
    /// Terminate the session's worker just before the next stream is created,
    /// as if it ended between the restore and the operation.
    terminate_before_stream: AtomicBool,
}

impl DelayedCleanup {
    fn new() -> Self {
        Self {
            inner: LocalSessionManager::default(),
            gate: watch::Sender::new(false),
            cleanup_started: Notify::new(),
            has_session_calls: AtomicUsize::new(0),
            pause_when_removed: AtomicBool::new(false),
            removal_seen: Notify::new(),
            resume: Notify::new(),
            restore_calls: AtomicUsize::new(0),
            release_cleanup_after_restore: AtomicUsize::new(0),
            stall_has_session_from: AtomicUsize::new(0),
            fail_has_session_at: AtomicUsize::new(0),
            signal_next_lookup: AtomicBool::new(false),
            lookup_done: Notify::new(),
            failing_streams: AtomicUsize::new(0),
            terminate_before_stream: AtomicBool::new(false),
        }
    }

    /// Terminate the session's worker and wait until its task has started the
    /// (held) removal of its handle, so the handle stays listed but is dead.
    async fn terminate_worker(&self, id: &SessionId) {
        let handle = self.inner.sessions.read().await.get(id).cloned().unwrap();
        handle.close().await.unwrap();
        tokio::time::timeout(WAIT, self.cleanup_started.notified())
            .await
            .expect("the terminated worker did not start its cleanup");
    }
}

impl SessionManager for DelayedCleanup {
    type Error = LocalSessionManagerError;
    type Transport = <LocalSessionManager as SessionManager>::Transport;

    async fn create_session(&self) -> Result<(SessionId, Self::Transport), Self::Error> {
        self.inner.create_session().await
    }

    async fn initialize_session(
        &self,
        id: &SessionId,
        message: ClientJsonRpcMessage,
    ) -> Result<ServerJsonRpcMessage, Self::Error> {
        self.inner.initialize_session(id, message).await
    }

    async fn has_session(&self, id: &SessionId) -> Result<bool, Self::Error> {
        let call = self.has_session_calls.fetch_add(1, Ordering::SeqCst) + 1;
        let stall_from = self.stall_has_session_from.load(Ordering::SeqCst);
        if stall_from != 0 && call >= stall_from {
            std::future::pending::<()>().await;
        }
        if call == self.fail_has_session_at.load(Ordering::SeqCst) {
            return Err(LocalSessionManagerError::SessionNotFound(id.clone()));
        }
        let listed = self.inner.has_session(id).await?;
        if !listed && self.pause_when_removed.swap(false, Ordering::SeqCst) {
            self.removal_seen.notify_one();
            self.resume.notified().await;
        }
        if self.signal_next_lookup.swap(false, Ordering::SeqCst) {
            self.lookup_done.notify_one();
        }
        Ok(listed)
    }

    fn is_session_gone(&self, error: &Self::Error) -> bool {
        self.inner.is_session_gone(error)
    }

    async fn close_session(&self, id: &SessionId) -> Result<(), Self::Error> {
        self.cleanup_started.notify_one();
        let mut gate = self.gate.subscribe();
        let _ = gate.wait_for(|open| *open).await;
        self.inner.close_session(id).await
    }

    async fn create_stream(
        &self,
        id: &SessionId,
        message: ClientJsonRpcMessage,
    ) -> Result<impl Stream<Item = ServerSseMessage> + Send + Sync + 'static, Self::Error> {
        if self.terminate_before_stream.swap(false, Ordering::SeqCst) {
            self.terminate_worker(id).await;
        }
        if take_one(&self.failing_streams) {
            return Err(LocalSessionManagerError::SessionNotFound(id.clone()));
        }
        self.inner.create_stream(id, message).await
    }

    async fn accept_message(
        &self,
        id: &SessionId,
        message: ClientJsonRpcMessage,
    ) -> Result<(), Self::Error> {
        self.inner.accept_message(id, message).await
    }

    async fn create_standalone_stream(
        &self,
        id: &SessionId,
    ) -> Result<impl Stream<Item = ServerSseMessage> + Send + Sync + 'static, Self::Error> {
        self.inner.create_standalone_stream(id).await
    }

    async fn resume(
        &self,
        id: &SessionId,
        last_event_id: String,
    ) -> Result<impl Stream<Item = ServerSseMessage> + Send + Sync + 'static, Self::Error> {
        self.inner.resume(id, last_event_id).await
    }

    async fn restore_session(
        &self,
        id: SessionId,
    ) -> Result<RestoreOutcome<Self::Transport>, Self::Error> {
        let call = self.restore_calls.fetch_add(1, Ordering::SeqCst) + 1;
        let outcome = self.inner.restore_session(id.clone()).await;
        if call == self.release_cleanup_after_restore.load(Ordering::SeqCst) {
            self.gate.send_replace(true);
            while self.inner.has_session(&id).await? {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
        outcome
    }
}

fn list_tools() -> http::Request<Body> {
    http::Request::builder()
        .method("POST")
        .uri("http://localhost/mcp")
        .header(http::header::HOST, "localhost")
        .header(http::header::ACCEPT, "application/json, text/event-stream")
        .header(http::header::CONTENT_TYPE, "application/json")
        .header("Mcp-Session-Id", SESSION)
        .body(Body::from(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
        ))
        .unwrap()
}

fn delete() -> http::Request<Body> {
    http::Request::builder()
        .method("DELETE")
        .uri("http://localhost/mcp")
        .header(http::header::HOST, "localhost")
        .header("Mcp-Session-Id", SESSION)
        .body(Body::empty())
        .unwrap()
}

/// The response asks the client to retry later, without claiming that a
/// restore is in progress.
async fn assert_retryable(
    response: http::Response<
        impl axum::body::HttpBody<Data = axum::body::Bytes, Error = std::convert::Infallible>
            + Send
            + 'static,
    >,
) {
    assert_eq!(response.status(), http::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        response
            .headers()
            .get(http::header::RETRY_AFTER)
            .map(|v| v.as_bytes()),
        Some(&b"1"[..])
    );
    let body = axum::body::to_bytes(Body::new(response.into_body()), 4096)
        .await
        .unwrap();
    assert_eq!(
        &body[..],
        b"Service Unavailable: Session is temporarily unavailable, retry the request"
    );
}

/// A service whose store holds the session and has no worker for it yet.
fn stored_session() -> (
    StreamableHttpService<Handler, DelayedCleanup>,
    Arc<DelayedCleanup>,
    Arc<MemoryStore>,
) {
    let store = Arc::new(MemoryStore::default());
    store.sessions.lock().unwrap().insert(
        SESSION.to_owned(),
        SessionState::new(InitializeRequestParams::default()),
    );
    let manager = Arc::new(DelayedCleanup::new());
    let mut config = StreamableHttpServerConfig::default();
    config.session_store = Some(store.clone());
    let service = StreamableHttpService::new(|| Ok(Handler), manager.clone(), config);
    (service, manager, store)
}

/// Restore the stored session, then terminate its worker while the removal of
/// its handle is held, so the handle stays listed but no longer works.
async fn session_with_stale_worker() -> (
    StreamableHttpService<Handler, DelayedCleanup>,
    Arc<DelayedCleanup>,
    Arc<MemoryStore>,
) {
    let (service, manager, store) = stored_session();
    let first = service.handle(list_tools()).await.status();
    assert!(first.is_success(), "the first restore failed with {first}");

    let id: SessionId = SESSION.into();
    manager.terminate_worker(&id).await;
    assert!(manager.has_session(&id).await.unwrap());
    (service, manager, store)
}

fn print_request(label: &str) {
    println!("{label}");
    println!("    > POST /mcp");
    println!("    > Mcp-Session-Id: <redacted-session>");
    println!(r#"    > {{"jsonrpc":"2.0","id":1,"method":"tools/list"}}"#);
}

async fn print_response(response: http::Response<axum::body::Body>, started: std::time::Instant) {
    let status = response.status();
    let retry_after = response
        .headers()
        .get(http::header::RETRY_AFTER)
        .map(|v| v.to_str().unwrap().to_owned());
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    let text = String::from_utf8_lossy(&bytes);
    let body = text
        .lines()
        .find(|l| l.contains("jsonrpc"))
        .or_else(|| text.lines().find(|l| !l.trim().is_empty()))
        .unwrap_or("")
        .trim();
    let body: String = body.chars().take(88).collect();
    println!("    < {status}");
    match retry_after {
        Some(v) => println!("    < Retry-After: {v}"),
        None => println!("    < Retry-After: (none)"),
    }
    println!("    < {body}");
    println!("    answered after {:.1} s", started.elapsed().as_secs_f64());
}

fn verdict(status: http::StatusCode) -> &'static str {
    match status.as_u16() {
        503 => "client keeps the session and retries after Retry-After",
        404 => "client drops the session and must initialize a new one",
        _ if status.is_success() => "client used the session",
        _ => "client reports an error",
    }
}

#[tokio::test]
async fn demo_1_live_worker_final_lookup_finds_state_expired() {
    println!("Case 1: the worker is live; request A's final store lookup finds the saved copy expired");
    let (service, manager, store) = stored_session();
    assert!(service.handle(list_tools()).await.status().is_success());
    manager.failing_streams.store(3, Ordering::SeqCst);
    store.expire_and_hold_load.store(4, Ordering::SeqCst);
    let started = std::time::Instant::now();
    let request_a = tokio::spawn({
        let service = service.clone();
        async move { service.handle(list_tools()).await }
    });
    tokio::time::timeout(WAIT, store.load_held.notified()).await.unwrap();
    manager.signal_next_lookup.store(true, Ordering::SeqCst);
    let waiter_joined = manager.lookup_done.notified();
    let request_b = tokio::spawn({
        let service = service.clone();
        async move { service.handle(list_tools()).await }
    });
    tokio::time::timeout(WAIT, waiter_joined).await.unwrap();
    store.release_load.notify_one();
    let a = tokio::time::timeout(WAIT, request_a).await.unwrap().unwrap().map(Body::new);
    let b = tokio::time::timeout(WAIT, request_b).await.unwrap().unwrap().map(Body::new);
    let (sa, sb) = (a.status(), b.status());
    print_request("  Request A (its two restores used, saved copy expired at the final lookup)");
    print_response(a, started).await;
    println!("    => {}", verdict(sa));
    print_request("  Request B (same session, reaches the live worker)");
    print_response(b, started).await;
    println!("    => {}", verdict(sb));
    let id: SessionId = SESSION.into();
    println!("  Worker still listed afterwards: {}", manager.has_session(&id).await.unwrap());
}

#[tokio::test]
async fn demo_2_dead_handle_listed_through_the_timeout() {
    println!("Case 2: the worker is dead and cleanup leaves its handle listed; the saved copy is gone");
    let (service, manager, store) = session_with_stale_worker().await;
    store.remove_after_load.store(3, Ordering::SeqCst);
    let started = std::time::Instant::now();
    let response = tokio::time::timeout(WAIT, service.handle(list_tools())).await.unwrap().map(Body::new);
    let status = response.status();
    print_request("  Request (its two restores used, then the final check)");
    print_response(response, started).await;
    println!("    => {}", verdict(status));
    let id: SessionId = SESSION.into();
    println!("  Dead handle still listed afterwards: {}", manager.has_session(&id).await.unwrap());
}

#[tokio::test]
async fn demo_3_dead_handle_removed() {
    println!("Case 3: the worker is dead, cleanup removes its handle; the saved copy is gone");
    let (service, manager, store) = session_with_stale_worker().await;
    store.remove_after_load.store(3, Ordering::SeqCst);
    manager.release_cleanup_after_restore.store(3, Ordering::SeqCst);
    let started = std::time::Instant::now();
    let response = tokio::time::timeout(WAIT, service.handle(list_tools())).await.unwrap().map(Body::new);
    let status = response.status();
    print_request("  Request (its two restores used, then the final check)");
    print_response(response, started).await;
    println!("    => {}", verdict(status));
    let id: SessionId = SESSION.into();
    println!("  Handle still listed afterwards: {}", manager.has_session(&id).await.unwrap());
}
