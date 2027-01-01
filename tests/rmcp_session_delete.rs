//! DELETE and store-backed session restore must agree on whether a session
//! still exists, including when they overlap or when the store fails.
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
use tokio::sync::Notify;

const SESSION: &str = "stored-only-session";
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

/// An in-memory store whose loads and deletes a test can hold or fail.
#[derive(Default)]
struct TestStore {
    sessions: Mutex<HashMap<String, SessionState>>,
    loads: AtomicUsize,
    /// Hold the first load before it reads, until `release_first_load`.
    hold_first_load: AtomicBool,
    first_load_started: Notify,
    release_first_load: Notify,
    /// Hold every later load after it has read, until `release_later_loads`.
    hold_later_loads: AtomicBool,
    later_load_read: Notify,
    release_later_loads: Notify,
    /// Number of deletes left that fail without removing anything.
    failing_deletes: AtomicUsize,
}

impl TestStore {
    fn with_session() -> Arc<Self> {
        let store = Arc::new(Self::default());
        store.sessions.lock().unwrap().insert(
            SESSION.to_owned(),
            SessionState::new(InitializeRequestParams::default()),
        );
        store
    }

    fn has_session(&self) -> bool {
        self.sessions.lock().unwrap().contains_key(SESSION)
    }
}

impl SessionStore for TestStore {
    fn load<'a, 'b, 'c>(&'a self, session_id: &'b str) -> StoreFuture<'c, Option<SessionState>>
    where
        'a: 'c,
        'b: 'c,
        Self: 'c,
    {
        Box::pin(async move {
            let first = self.loads.fetch_add(1, Ordering::SeqCst) == 0;
            if first && self.hold_first_load.load(Ordering::SeqCst) {
                self.first_load_started.notify_one();
                self.release_first_load.notified().await;
            }
            let state = self.sessions.lock().unwrap().get(session_id).cloned();
            if !first && self.hold_later_loads.load(Ordering::SeqCst) {
                self.later_load_read.notify_one();
                self.release_later_loads.notified().await;
            }
            Ok(state)
        })
    }

    fn store<'a, 'b, 'c, 'd>(
        &'a self,
        session_id: &'b str,
        state: &'c SessionState,
    ) -> StoreFuture<'d, ()>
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
                .insert(session_id.to_owned(), state.clone());
            Ok(())
        })
    }

    fn delete<'a, 'b, 'c>(&'a self, session_id: &'b str) -> StoreFuture<'c, ()>
    where
        'a: 'c,
        'b: 'c,
        Self: 'c,
    {
        Box::pin(async move {
            let fail = take_one(&self.failing_deletes);
            if fail {
                return Err("store unavailable".into());
            }
            self.sessions.lock().unwrap().remove(session_id);
            Ok(())
        })
    }
}

/// The local session manager, reporting the next lookup that misses.
///
/// A request for a session the manager does not list goes from that lookup
/// to the pending-operation map without an await, where it either joins the
/// operation that holds the session or registers its own restore. On a
/// current-thread runtime the test task cannot run in between, so once
/// `missed_lookup` wakes it, a request that found the session held has
/// already joined that operation.
#[derive(Default)]
struct WatchedManager {
    inner: LocalSessionManager,
    watch_next_miss: AtomicBool,
    missed_lookup: Notify,
}

impl SessionManager for WatchedManager {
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
        let listed = self.inner.has_session(id).await?;
        if !listed && self.watch_next_miss.swap(false, Ordering::SeqCst) {
            self.missed_lookup.notify_one();
        }
        Ok(listed)
    }

    fn is_session_gone(&self, error: &Self::Error) -> bool {
        self.inner.is_session_gone(error)
    }

    async fn close_session(&self, id: &SessionId) -> Result<(), Self::Error> {
        self.inner.close_session(id).await
    }

    async fn create_stream(
        &self,
        id: &SessionId,
        message: ClientJsonRpcMessage,
    ) -> Result<impl Stream<Item = ServerSseMessage> + Send + Sync + 'static, Self::Error> {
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
        self.inner.restore_session(id).await
    }
}

/// Start a request for the session while a DELETE holds it, and return once
/// the request has joined the DELETE's pending operation (see
/// [`WatchedManager`]). The DELETE must already be stopped in its lookup.
async fn join_held_delete<T: Send + 'static>(
    manager: &WatchedManager,
    store: &TestStore,
    request: impl Future<Output = T> + Send + 'static,
) -> tokio::task::JoinHandle<T> {
    manager.watch_next_miss.store(true, Ordering::SeqCst);
    let task = tokio::spawn(request);
    tokio::time::timeout(WAIT, manager.missed_lookup.notified())
        .await
        .expect("the request did not look the session up");
    assert_eq!(
        store.loads.load(Ordering::SeqCst),
        1,
        "the request loaded the session instead of waiting on the DELETE"
    );
    task
}

fn service(
    store: &Arc<TestStore>,
) -> (
    StreamableHttpService<Handler, WatchedManager>,
    Arc<WatchedManager>,
) {
    let manager = Arc::new(WatchedManager::default());
    let mut config = StreamableHttpServerConfig::default();
    config.session_store = Some(store.clone());
    let service = StreamableHttpService::new(|| Ok(Handler), manager.clone(), config);
    (service, manager)
}

fn request(method: &str, protocol_version: Option<&str>, body: Body) -> http::Request<Body> {
    let mut builder = http::Request::builder()
        .method(method)
        .uri("http://localhost/mcp")
        .header(http::header::HOST, "localhost")
        .header(http::header::ACCEPT, "application/json, text/event-stream")
        .header(http::header::CONTENT_TYPE, "application/json")
        .header("Mcp-Session-Id", SESSION);
    if let Some(version) = protocol_version {
        builder = builder.header("MCP-Protocol-Version", version);
    }
    builder.body(body).unwrap()
}

fn delete() -> http::Request<Body> {
    request("DELETE", None, Body::empty())
}

fn list_tools() -> http::Request<Body> {
    let body = Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#);
    request("POST", None, body)
}

async fn has_session(manager: &WatchedManager) -> bool {
    let id: SessionId = SESSION.into();
    manager.has_session(&id).await.unwrap()
}

/// Wait, for a bounded time, until the first store load has started and is
/// held, so an early return that never reaches the store fails the test.
async fn wait_for_first_load(store: &TestStore) {
    tokio::time::timeout(WAIT, store.first_load_started.notified())
        .await
        .expect("the first store load did not start");
}

// These tests run on a current-thread runtime, which `join_held_delete` relies
// on to know that a request has joined the DELETE before it is released.
#[tokio::test(flavor = "current_thread")]
async fn a_restore_that_overlaps_a_delete_does_not_bring_the_session_back() {
    let store = TestStore::with_session();
    store.hold_first_load.store(true, Ordering::SeqCst);
    store.hold_later_loads.store(true, Ordering::SeqCst);
    let (service, manager) = service(&store);

    // The DELETE passes its restore check and stops in its store lookup.
    let deleting = tokio::spawn({
        let service = service.clone();
        async move { service.handle(delete()).await.status() }
    });
    wait_for_first_load(&store).await;

    // A request for the same session joins the DELETE instead of loading
    // the stored state itself.
    let reader = join_held_delete(&manager, &store, {
        let service = service.clone();
        async move { service.handle(list_tools()).await.status() }
    })
    .await;

    store.release_first_load.notify_one();
    let delete_status = tokio::time::timeout(WAIT, deleting).await.unwrap().unwrap();
    assert_eq!(delete_status, http::StatusCode::ACCEPTED);

    // A regression that lets the request load after all is held here until
    // the DELETE has finished, so it cannot pass by loading too early.
    store.release_later_loads.notify_one();
    let read = tokio::time::timeout(WAIT, reader).await.unwrap().unwrap();
    // The waiting request learns that the session was deleted, not that the
    // restore failed.
    assert_eq!(read, http::StatusCode::NOT_FOUND);
    assert_eq!(
        store.loads.load(Ordering::SeqCst),
        1,
        "the request loaded the session"
    );

    assert!(
        !has_session(&manager).await,
        "the deleted session was restored"
    );
    assert!(!store.has_session());
}

#[tokio::test]
async fn a_failed_store_delete_is_reported_and_a_retry_removes_the_session() {
    let store = TestStore::with_session();
    store.failing_deletes.store(1, Ordering::SeqCst);
    let (service, manager) = service(&store);

    let first = service.handle(delete()).await.status();
    assert_eq!(first, http::StatusCode::INTERNAL_SERVER_ERROR);
    assert!(store.has_session(), "the failed delete removed the session");

    let retry = service.handle(delete()).await.status();
    assert_eq!(retry, http::StatusCode::ACCEPTED);
    assert!(!store.has_session());

    let read = service.handle(list_tools()).await.status();
    assert_eq!(read, http::StatusCode::NOT_FOUND);
    assert!(!has_session(&manager).await);
}

#[tokio::test]
async fn a_rejected_delete_does_not_wait_for_or_fail_a_restore_in_flight() {
    let store = TestStore::with_session();
    store.hold_first_load.store(true, Ordering::SeqCst);
    let (service, manager) = service(&store);

    // A valid request starts restoring the session and stops in its store
    // lookup, holding the session's pending entry.
    let reader = tokio::spawn({
        let service = service.clone();
        async move { service.handle(list_tools()).await.status() }
    });
    wait_for_first_load(&store).await;

    // A DELETE with an unsupported protocol version must be rejected before
    // it reserves the session. If it reserved first, it would wait here for
    // the held restore and the bounded wait would fail.
    let rejected = tokio::time::timeout(
        WAIT,
        service.handle(request("DELETE", Some("1999-01-01"), Body::empty())),
    )
    .await
    .expect("the rejected DELETE waited for the restore")
    .status();
    assert_eq!(rejected, http::StatusCode::BAD_REQUEST);

    store.release_first_load.notify_one();
    let read = tokio::time::timeout(WAIT, reader).await.unwrap().unwrap();
    assert!(read.is_success(), "the restore failed with {read}");
    assert!(has_session(&manager).await);
    assert!(store.has_session());
}

#[tokio::test(flavor = "current_thread")]
async fn a_request_waiting_on_a_failed_delete_is_told_the_delete_failed() {
    let store = TestStore::with_session();
    store.hold_first_load.store(true, Ordering::SeqCst);
    store.failing_deletes.store(1, Ordering::SeqCst);
    let (service, manager) = service(&store);

    // The DELETE holds the session and stops in its store lookup.
    let deleting = tokio::spawn({
        let service = service.clone();
        async move { service.handle(delete()).await.status() }
    });
    wait_for_first_load(&store).await;

    // A request for the same session joins the DELETE.
    let reader = join_held_delete(&manager, &store, {
        let service = service.clone();
        async move {
            let response = service.handle(list_tools()).await;
            let status = response.status();
            let body = axum::body::to_bytes(Body::new(response.into_body()), 4096)
                .await
                .unwrap();
            (status, String::from_utf8_lossy(&body).into_owned())
        }
    })
    .await;

    store.release_first_load.notify_one();
    let delete_status = tokio::time::timeout(WAIT, deleting).await.unwrap().unwrap();
    assert_eq!(delete_status, http::StatusCode::INTERNAL_SERVER_ERROR);

    let (status, body) = tokio::time::timeout(WAIT, reader).await.unwrap().unwrap();
    assert_eq!(status, http::StatusCode::INTERNAL_SERVER_ERROR);
    assert!(
        body.contains("open session: concurrent session delete failed"),
        "unexpected body: {body}"
    );
    assert!(!body.contains("restore"), "unexpected body: {body}");
    // The request's answer came from the DELETE it joined, not from a new
    // restore after the DELETE released the session.
    assert_eq!(
        store.loads.load(Ordering::SeqCst),
        1,
        "the request loaded the session"
    );
    assert!(store.has_session(), "the failed delete removed the session");
    assert!(!has_session(&manager).await);
}
