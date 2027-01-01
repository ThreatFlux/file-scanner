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

const SESSION: &str = "stored-session";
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

#[tokio::test]
async fn a_request_waits_for_a_terminated_worker_to_be_removed_and_restores_the_session() {
    let (service, manager, _store) = session_with_stale_worker().await;

    // The stale handle is removed while the request is retrying.
    let gate = manager.gate.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(200)).await;
        gate.send_replace(true);
    });

    let status = tokio::time::timeout(WAIT, service.handle(list_tools()))
        .await
        .unwrap()
        .status();
    assert!(status.is_success(), "the request failed with {status}");
    let id: SessionId = SESSION.into();
    assert!(manager.has_session(&id).await.unwrap());
}

#[tokio::test]
async fn a_request_gets_a_retryable_error_while_a_terminated_worker_is_not_removed() {
    let (service, _manager, store) = session_with_stale_worker().await;

    let response = tokio::time::timeout(WAIT, service.handle(list_tools()))
        .await
        .unwrap();
    assert_retryable(response).await;
    assert!(store.has_session());
}

#[tokio::test]
async fn a_worker_that_ends_right_after_the_first_restore_is_restored_again() {
    let (service, manager, _store) = stored_session();
    manager
        .terminate_before_stream
        .store(true, Ordering::SeqCst);

    // The request finds no worker, restores one, and that worker ends before
    // the request reaches it. Its handle is removed shortly afterwards.
    let gate = manager.gate.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(200)).await;
        gate.send_replace(true);
    });

    let status = tokio::time::timeout(WAIT, service.handle(list_tools()))
        .await
        .unwrap()
        .status();
    assert!(status.is_success(), "the request failed with {status}");
    let id: SessionId = SESSION.into();
    assert!(manager.has_session(&id).await.unwrap());
}

#[tokio::test]
async fn a_worker_that_ends_right_after_the_first_restore_and_stays_listed_gets_a_retryable_error()
{
    let (service, manager, _store) = stored_session();
    manager
        .terminate_before_stream
        .store(true, Ordering::SeqCst);

    let response = tokio::time::timeout(WAIT, service.handle(list_tools()))
        .await
        .unwrap();
    assert_retryable(response).await;
}

#[tokio::test]
async fn a_session_deleted_during_the_last_retry_is_reported_missing() {
    let (service, manager, store) = session_with_stale_worker().await;
    // Load 1 was the setup's restore. The request's two restores make loads
    // 2 and 3, and the session is deleted right after load 3 reads it. The
    // dead worker's handle is removed right after restore 3, so nothing is
    // left of the session at the final check.
    store.remove_after_load.store(3, Ordering::SeqCst);
    manager
        .release_cleanup_after_restore
        .store(3, Ordering::SeqCst);

    let response = tokio::time::timeout(WAIT, service.handle(list_tools()))
        .await
        .unwrap();
    assert_eq!(response.status(), http::StatusCode::NOT_FOUND);
    assert!(!response.headers().contains_key(http::header::RETRY_AFTER));
    assert!(!store.has_session());
}

/// Start a request on a session whose dead worker's handle stays listed, and
/// return once its final check has found the store empty and its wait for the
/// handle's removal has made a first lookup. Load 1 was the setup's restore
/// and the request's two restores make loads 2 and 3. Load 4 is the final
/// check's: it finds the state expired and is held until the test has armed
/// the lookup signal, so the earlier wait before the second restore is over
/// and the returned instant times the final wait alone.
async fn start_final_wait<T: Send + 'static>(
    manager: &DelayedCleanup,
    store: &MemoryStore,
    request: impl Future<Output = T> + Send + 'static,
) -> (tokio::task::JoinHandle<T>, std::time::Instant) {
    store.expire_and_hold_load.store(4, Ordering::SeqCst);
    let request = tokio::spawn(request);
    tokio::time::timeout(WAIT, store.load_held.notified())
        .await
        .expect("the final check did not read the store");
    manager.signal_next_lookup.store(true, Ordering::SeqCst);
    let started = std::time::Instant::now();
    store.release_load.notify_one();
    tokio::time::timeout(WAIT, manager.lookup_done.notified())
        .await
        .expect("the final check did not look for the handle after the store miss");
    (request, started)
}

#[tokio::test]
async fn a_handle_that_outlasts_the_cleanup_wait_gets_a_retry_after_the_state_expires() {
    let (service, manager, store) = session_with_stale_worker().await;
    let (request, started) = start_final_wait(&manager, &store, {
        let service = service.clone();
        async move { service.handle(list_tools()).await }
    })
    .await;

    // The dead worker's handle stays listed. The final check cannot tell it
    // from a live worker, so after its wait it does not report the session
    // missing.
    let response = tokio::time::timeout(WAIT, request).await.unwrap().unwrap();
    assert!(
        started.elapsed() >= Duration::from_secs(1),
        "the final check answered {:?} after the store miss, before its wait ended",
        started.elapsed()
    );
    assert_retryable(response).await;
    let id: SessionId = SESSION.into();
    assert!(manager.has_session(&id).await.unwrap());
    assert!(!store.has_session());
}

#[tokio::test]
async fn a_handle_removed_during_the_final_wait_reports_the_session_missing() {
    let (service, manager, store) = session_with_stale_worker().await;
    let (request, _started) = start_final_wait(&manager, &store, {
        let service = service.clone();
        async move { service.handle(list_tools()).await }
    })
    .await;

    // The dead worker's handle is removed while the final check waits.
    manager.gate.send_replace(true);

    let response = tokio::time::timeout(WAIT, request).await.unwrap().unwrap();
    assert_eq!(response.status(), http::StatusCode::NOT_FOUND);
    assert!(!response.headers().contains_key(http::header::RETRY_AFTER));
    let id: SessionId = SESSION.into();
    assert!(!manager.has_session(&id).await.unwrap());
    assert!(!store.has_session());
}

#[tokio::test]
async fn a_lookup_that_never_returns_does_not_stall_the_wait_for_removal() {
    let (service, manager, _store) = session_with_stale_worker().await;
    // The setup made two lookups and the request's presence check makes the
    // third. Every lookup after that, in the wait for removal, never returns.
    manager.stall_has_session_from.store(4, Ordering::SeqCst);

    let started = std::time::Instant::now();
    let response = tokio::time::timeout(WAIT, service.handle(list_tools()))
        .await
        .expect("the wait for removal did not end");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the request took {:?}",
        started.elapsed()
    );
    assert_retryable(response).await;
}

#[tokio::test]
async fn the_final_check_does_not_restore_a_third_time() {
    let (service, manager, store) = session_with_stale_worker().await;
    // Restore 1 was the setup's. The request's two restores are 2 and 3, and
    // the dead worker's handle disappears right after restore 3, before the
    // final check.
    manager
        .release_cleanup_after_restore
        .store(3, Ordering::SeqCst);

    let response = tokio::time::timeout(WAIT, service.handle(list_tools()))
        .await
        .unwrap();
    assert_retryable(response).await;
    assert_eq!(
        manager.restore_calls.load(Ordering::SeqCst),
        3,
        "the request restored more than twice"
    );
    let id: SessionId = SESSION.into();
    assert!(!manager.has_session(&id).await.unwrap());
    assert!(store.has_session());
}

#[tokio::test]
async fn a_live_worker_gets_a_retry_and_is_served_while_a_final_lookup_finds_the_state_expired() {
    let (service, manager, store) = stored_session();
    let first = service.handle(list_tools()).await.status();
    assert!(first.is_success(), "the first restore failed with {first}");

    // Request A finds its worker gone three times, although the worker is
    // live, so it restores twice and then makes its final store lookup, load
    // 4 (load 1 was the first restore). That lookup finds the saved state
    // expired and is held.
    manager.failing_streams.store(3, Ordering::SeqCst);
    store.expire_and_hold_load.store(4, Ordering::SeqCst);
    let request_a = tokio::spawn({
        let service = service.clone();
        async move { service.handle(list_tools()).await }
    });
    tokio::time::timeout(WAIT, store.load_held.notified())
        .await
        .expect("the final lookup did not start");

    // Request B finds the live worker and waits on A's lookup.
    manager.signal_next_lookup.store(true, Ordering::SeqCst);
    let waiter_joined = manager.lookup_done.notified();
    let request_b = tokio::spawn({
        let service = service.clone();
        async move { service.handle(list_tools()).await.status() }
    });
    tokio::time::timeout(WAIT, waiter_joined)
        .await
        .expect("the waiting request did not look the session up");
    store.release_load.notify_one();

    // The worker stays listed, so A, which cannot restore again, is told to
    // retry instead of being told that the session is gone.
    let response_a = tokio::time::timeout(WAIT, request_a)
        .await
        .unwrap()
        .unwrap();
    assert_retryable(response_a).await;
    let status_b = tokio::time::timeout(WAIT, request_b)
        .await
        .unwrap()
        .unwrap();
    assert!(
        status_b.is_success(),
        "the request with a live worker got {status_b}"
    );
}

#[tokio::test]
async fn a_request_with_a_live_worker_is_served_while_a_restore_finds_the_state_expired() {
    let (service, manager, store) = stored_session();
    let first = service.handle(list_tools()).await.status();
    assert!(first.is_success(), "the first restore failed with {first}");

    // Request A finds its worker gone once, although the worker is live, and
    // restores. That restore's load, load 2 (load 1 was the first restore),
    // finds the saved state expired and is held.
    manager.failing_streams.store(1, Ordering::SeqCst);
    store.expire_and_hold_load.store(2, Ordering::SeqCst);
    let request_a = tokio::spawn({
        let service = service.clone();
        async move { service.handle(list_tools()).await.status() }
    });
    tokio::time::timeout(WAIT, store.load_held.notified())
        .await
        .expect("the restore did not start");

    // Request B finds the live worker and waits on A's restore.
    manager.signal_next_lookup.store(true, Ordering::SeqCst);
    let waiter_joined = manager.lookup_done.notified();
    let request_b = tokio::spawn({
        let service = service.clone();
        async move { service.handle(list_tools()).await.status() }
    });
    tokio::time::timeout(WAIT, waiter_joined)
        .await
        .expect("the waiting request did not look the session up");
    store.release_load.notify_one();

    // A's restore finds no saved copy but the worker still listed, so A
    // retries its operation on that worker too.
    let status_a = tokio::time::timeout(WAIT, request_a)
        .await
        .unwrap()
        .unwrap();
    assert!(
        status_a.is_success(),
        "the restoring request got {status_a}"
    );
    let status_b = tokio::time::timeout(WAIT, request_b)
        .await
        .unwrap()
        .unwrap();
    assert!(
        status_b.is_success(),
        "the request with a live worker got {status_b}"
    );
}

#[tokio::test]
async fn a_request_with_a_live_worker_waiting_on_a_delete_gets_not_found() {
    let (service, manager, _store) = stored_session();
    let first = service.handle(list_tools()).await.status();
    assert!(first.is_success(), "the first restore failed with {first}");

    // The DELETE holds the session and stops while it closes the worker,
    // before the handle is removed.
    let deleting = tokio::spawn({
        let service = service.clone();
        async move { service.handle(delete()).await.status() }
    });
    tokio::time::timeout(WAIT, manager.cleanup_started.notified())
        .await
        .expect("the DELETE did not start closing the session");

    // A request still finds the worker listed and waits on the DELETE.
    manager.signal_next_lookup.store(true, Ordering::SeqCst);
    let waiter_joined = manager.lookup_done.notified();
    let reader = tokio::spawn({
        let service = service.clone();
        async move { service.handle(list_tools()).await.status() }
    });
    tokio::time::timeout(WAIT, waiter_joined)
        .await
        .expect("the waiting request did not look the session up");
    manager.gate.send_replace(true);

    let delete_status = tokio::time::timeout(WAIT, deleting).await.unwrap().unwrap();
    assert_eq!(delete_status, http::StatusCode::ACCEPTED);
    let status = tokio::time::timeout(WAIT, reader).await.unwrap().unwrap();
    assert_eq!(status, http::StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_replacement_that_finished_before_the_request_registered_is_used() {
    let (service, manager, store) = session_with_stale_worker().await;
    manager.pause_when_removed.store(true, Ordering::SeqCst);

    // Request A restores once, finds the dead worker again and waits for its
    // handle to be removed.
    let request_a = tokio::spawn({
        let service = service.clone();
        async move { service.handle(list_tools()).await.status() }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    manager.gate.send_replace(true);
    tokio::time::timeout(WAIT, manager.removal_seen.notified())
        .await
        .expect("request A did not see the handle removed");

    // Before A registers its next restore, request B restores a replacement
    // worker and finishes, and then the saved copy expires.
    // B reads its whole response, so its request is finished.
    let response_b = tokio::time::timeout(WAIT, service.handle(list_tools()))
        .await
        .unwrap();
    assert!(
        response_b.status().is_success(),
        "request B got {}",
        response_b.status()
    );
    let body_b = tokio::time::timeout(
        WAIT,
        axum::body::to_bytes(Body::new(response_b.into_body()), 64 * 1024),
    )
    .await
    .expect("request B's response did not end")
    .unwrap();
    assert!(
        String::from_utf8_lossy(&body_b).contains("\"result\""),
        "request B got no result"
    );
    store.sessions.lock().unwrap().remove(SESSION);
    manager.resume.notify_one();

    let status_a = tokio::time::timeout(WAIT, request_a)
        .await
        .unwrap()
        .unwrap();
    assert!(status_a.is_success(), "request A got {status_a}");
    // The setup's restore, A's first restore and B's restore; A's second
    // attempt found no saved copy and used B's worker without restoring.
    assert_eq!(manager.restore_calls.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn a_failed_lookup_after_a_store_miss_gives_a_retryable_error_and_spares_a_live_waiter() {
    let (service, manager, store) = stored_session();
    let first = service.handle(list_tools()).await.status();
    assert!(first.is_success(), "the first restore failed with {first}");

    // Request A finds its live worker gone once and restores. Its load,
    // load 2, finds the saved copy expired and is held. Lookup 1 was the first
    // request's check, lookup 2 is A's and lookup 3 is B's; A's lookup for a
    // replacement worker, lookup 4, returns an error.
    manager.failing_streams.store(1, Ordering::SeqCst);
    manager.fail_has_session_at.store(4, Ordering::SeqCst);
    store.expire_and_hold_load.store(2, Ordering::SeqCst);
    let request_a = tokio::spawn({
        let service = service.clone();
        async move { service.handle(list_tools()).await }
    });
    tokio::time::timeout(WAIT, store.load_held.notified())
        .await
        .expect("the restore did not start");

    // Request B finds the live worker and waits on A's restore.
    manager.signal_next_lookup.store(true, Ordering::SeqCst);
    let waiter_joined = manager.lookup_done.notified();
    let request_b = tokio::spawn({
        let service = service.clone();
        async move { service.handle(list_tools()).await }
    });
    tokio::time::timeout(WAIT, waiter_joined)
        .await
        .expect("the waiting request did not look the session up");
    store.release_load.notify_one();

    let response_a = tokio::time::timeout(WAIT, request_a)
        .await
        .unwrap()
        .unwrap();
    assert_retryable(response_a).await;
    // B already has a live worker, and A's failed lookup says nothing
    // against it.
    let response_b = tokio::time::timeout(WAIT, request_b)
        .await
        .unwrap()
        .unwrap();
    assert!(
        response_b.status().is_success(),
        "the request with a live worker got {}",
        response_b.status()
    );
}

#[tokio::test]
async fn a_stalled_lookup_after_a_store_miss_gives_a_retryable_error() {
    let (service, manager, store) = stored_session();
    let first = service.handle(list_tools()).await.status();
    assert!(first.is_success(), "the first restore failed with {first}");

    // Request A finds its live worker gone once and restores, but the saved
    // copy has expired. Lookup 1 was the first request's check and lookup 2
    // is A's; A's lookup for a replacement worker, lookup 3, never returns.
    store.sessions.lock().unwrap().remove(SESSION);
    manager.failing_streams.store(1, Ordering::SeqCst);
    manager.stall_has_session_from.store(3, Ordering::SeqCst);

    let started = std::time::Instant::now();
    let response = tokio::time::timeout(WAIT, service.handle(list_tools()))
        .await
        .expect("the lookup was not bounded");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the request took {:?}",
        started.elapsed()
    );
    assert_retryable(response).await;
}
