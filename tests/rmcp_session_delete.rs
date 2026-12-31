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
use rmcp::{
    model::{InitializeRequestParams, ServerCapabilities, ServerConfig},
    transport::streamable_http_server::{
        session::{
            local::LocalSessionManager,
            store::{SessionState, SessionStore, SessionStoreError},
        },
        SessionId, SessionManager, StreamableHttpServerConfig, StreamableHttpService,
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

fn service(
    store: &Arc<TestStore>,
) -> (
    StreamableHttpService<Handler, LocalSessionManager>,
    Arc<LocalSessionManager>,
) {
    let manager = Arc::new(LocalSessionManager::default());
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

async fn has_session(manager: &LocalSessionManager) -> bool {
    let id: SessionId = SESSION.into();
    manager.has_session(&id).await.unwrap()
}

#[tokio::test]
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
    store.first_load_started.notified().await;

    // A request for the same session starts while the DELETE is stopped. Without
    // a reservation it loads the stored state and stops before restoring it.
    let reader = tokio::spawn({
        let service = service.clone();
        async move { service.handle(list_tools()).await.status() }
    });
    tokio::time::sleep(Duration::from_millis(200)).await;

    store.release_first_load.notify_one();
    let delete_status = tokio::time::timeout(WAIT, deleting).await.unwrap().unwrap();
    assert_eq!(delete_status, http::StatusCode::ACCEPTED);

    store.release_later_loads.notify_one();
    let read = tokio::time::timeout(WAIT, reader).await.unwrap().unwrap();
    // The waiting request learns that the session was deleted, not that the
    // restore failed.
    assert_eq!(read, http::StatusCode::NOT_FOUND);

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
async fn a_rejected_delete_does_not_fail_a_restore_that_overlaps_it() {
    let store = TestStore::with_session();
    store.hold_first_load.store(true, Ordering::SeqCst);
    let (service, manager) = service(&store);

    // A DELETE with an unsupported protocol version arrives first. It must be
    // rejected before it holds the session against restores.
    let rejected = tokio::spawn({
        let service = service.clone();
        async move {
            service
                .handle(request("DELETE", Some("1999-01-01"), Body::empty()))
                .await
                .status()
        }
    });
    tokio::time::sleep(Duration::from_millis(200)).await;

    // A valid request for the same session starts restoring it from the store.
    let reader = tokio::spawn({
        let service = service.clone();
        async move { service.handle(list_tools()).await.status() }
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    store.release_first_load.notify_one();

    let rejected = tokio::time::timeout(WAIT, rejected).await.unwrap().unwrap();
    assert_eq!(rejected, http::StatusCode::BAD_REQUEST);
    let read = tokio::time::timeout(WAIT, reader).await.unwrap().unwrap();
    assert!(read.is_success(), "the restore failed with {read}");
    assert!(has_session(&manager).await);
    assert!(store.has_session());
}

#[tokio::test]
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
    store.first_load_started.notified().await;

    // A request for the same session waits on the DELETE.
    let reader = tokio::spawn({
        let service = service.clone();
        async move {
            let response = service.handle(list_tools()).await;
            let status = response.status();
            let body = axum::body::to_bytes(Body::new(response.into_body()), 4096)
                .await
                .unwrap();
            (status, String::from_utf8_lossy(&body).into_owned())
        }
    });
    tokio::time::sleep(Duration::from_millis(200)).await;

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
    assert!(store.has_session(), "the failed delete removed the session");
    assert!(!has_session(&manager).await);
}
