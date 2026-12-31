//! A request that finds its session's worker terminated, while the worker's
//! handle still waits for cleanup, must not be told the session is missing
//! when the session store still holds it.
use std::{
    collections::HashMap,
    future::Future,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering},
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

struct Handler;

impl ServerHandler for Handler {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
    }
}

type StoreFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, SessionStoreError>> + Send + 'a>>;

#[derive(Default)]
struct MemoryStore(Mutex<HashMap<String, SessionState>>);

impl SessionStore for MemoryStore {
    fn load<'a, 'b, 'c>(&'a self, id: &'b str) -> StoreFuture<'c, Option<SessionState>>
    where
        'a: 'c,
        'b: 'c,
        Self: 'c,
    {
        Box::pin(async move { Ok(self.0.lock().unwrap().get(id).cloned()) })
    }

    fn store<'a, 'b, 'c, 'd>(&'a self, id: &'b str, state: &'c SessionState) -> StoreFuture<'d, ()>
    where
        'a: 'd,
        'b: 'd,
        'c: 'd,
        Self: 'd,
    {
        Box::pin(async move {
            self.0.lock().unwrap().insert(id.to_owned(), state.clone());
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
            self.0.lock().unwrap().remove(id);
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
        self.inner.has_session(id).await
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

/// A service whose store holds the session and has no worker for it yet.
fn stored_session() -> (
    StreamableHttpService<Handler, DelayedCleanup>,
    Arc<DelayedCleanup>,
) {
    let store = Arc::new(MemoryStore::default());
    store.0.lock().unwrap().insert(
        SESSION.to_owned(),
        SessionState::new(InitializeRequestParams::default()),
    );
    let manager = Arc::new(DelayedCleanup::new());
    let mut config = StreamableHttpServerConfig::default();
    config.session_store = Some(store);
    let service = StreamableHttpService::new(|| Ok(Handler), manager.clone(), config);
    (service, manager)
}

/// Restore the stored session, then terminate its worker while the removal of
/// its handle is held, so the handle stays listed but no longer works.
async fn session_with_stale_worker() -> (
    StreamableHttpService<Handler, DelayedCleanup>,
    Arc<DelayedCleanup>,
) {
    let (service, manager) = stored_session();
    let first = service.handle(list_tools()).await.status();
    assert!(first.is_success(), "the first restore failed with {first}");

    let id: SessionId = SESSION.into();
    manager.terminate_worker(&id).await;
    assert!(manager.has_session(&id).await.unwrap());
    (service, manager)
}

#[tokio::test]
async fn a_request_waits_for_a_terminated_worker_to_be_removed_and_restores_the_session() {
    let (service, manager) = session_with_stale_worker().await;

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
    let (service, _manager) = session_with_stale_worker().await;

    let response = tokio::time::timeout(WAIT, service.handle(list_tools()))
        .await
        .unwrap();
    assert_eq!(response.status(), http::StatusCode::SERVICE_UNAVAILABLE);
    assert!(response.headers().contains_key(http::header::RETRY_AFTER));
}

#[tokio::test]
async fn a_worker_that_ends_right_after_the_first_restore_is_restored_again() {
    let (service, manager) = stored_session();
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
    let (service, manager) = stored_session();
    manager
        .terminate_before_stream
        .store(true, Ordering::SeqCst);

    let response = tokio::time::timeout(WAIT, service.handle(list_tools()))
        .await
        .unwrap();
    assert_eq!(response.status(), http::StatusCode::SERVICE_UNAVAILABLE);
    assert!(response.headers().contains_key(http::header::RETRY_AFTER));
}
