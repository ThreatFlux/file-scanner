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

const SESSION: &str = "redacted-session";
const WAIT: Duration = Duration::from_secs(10);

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
        if self
            .failing_streams
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
        {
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


async fn line(label: &str, response: http::Response<axum::body::Body>, t: Duration) {
    let status = response.status();
    let ra = response.headers().get(http::header::RETRY_AFTER).map(|v| v.to_str().unwrap().to_owned()).unwrap_or_else(|| "(none)".to_owned());
    let bytes = axum::body::to_bytes(response.into_body(), 4096).await.unwrap();
    let text = String::from_utf8_lossy(&bytes).lines().next().unwrap_or("").trim().to_owned();
    let text = if String::from_utf8_lossy(&bytes).contains("\"result\"") { "event stream: the request was served".to_owned() } else { text };
    println!("{label}");
    println!("    status:       {status}");
    println!("    Retry-After:  {ra}");
    println!("    body:         {text}");
    println!("    answered in:  {:.1} s", t.as_secs_f64());
}

#[tokio::test(flavor = "multi_thread")]
async fn demo() {
    println!("Flow 1: request A restores, the saved copy has expired, and the session");
    println!("        manager's lookup for a replacement worker returns an error;");
    println!("        request B, which found a live worker, waits on A's restore");
    let (service, manager, store) = stored_session();
    assert!(service.handle(list_tools()).await.status().is_success());
    manager.failing_streams.store(1, Ordering::SeqCst);
    manager.fail_has_session_at.store(4, Ordering::SeqCst);
    store.expire_and_hold_load.store(2, Ordering::SeqCst);
    let t0 = std::time::Instant::now();
    let a = tokio::spawn({ let s = service.clone(); async move { s.handle(list_tools()).await.map(Body::new) } });
    store.load_held.notified().await;
    let b = tokio::spawn({ let s = service.clone(); async move { s.handle(list_tools()).await.map(Body::new) } });
    tokio::time::sleep(Duration::from_millis(200)).await;
    store.release_load.notify_one();
    let a = a.await.unwrap(); let ta = t0.elapsed();
    let b = b.await.unwrap(); let tb = t0.elapsed();
    line("  Request A (restore)", a, ta).await;
    line("  Request B (waiting, live worker)", b, tb).await;
    println!();
    println!("Flow 2: the same restore, but the lookup never returns");
    let (service, manager, store) = stored_session();
    assert!(service.handle(list_tools()).await.status().is_success());
    store.sessions.lock().unwrap().remove(SESSION);
    manager.failing_streams.store(1, Ordering::SeqCst);
    manager.stall_has_session_from.store(3, Ordering::SeqCst);
    let t0 = std::time::Instant::now();
    let r = service.handle(list_tools()).await.map(Body::new);
    line("  Request (restore)", r, t0.elapsed()).await;
}
