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

const SESSION: &str = "redacted-session";
const WAIT: Duration = Duration::from_secs(10);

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
            let fail = self
                .failing_deletes
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok();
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


async fn show(label: &str, response: http::Response<impl http_body::Body<Data = axum::body::Bytes, Error = std::convert::Infallible> + Send + 'static>) {
    let status = response.status();
    let retry_after = response.headers().get(http::header::RETRY_AFTER).map(|v| v.to_str().unwrap().to_owned()).unwrap_or_else(|| "(none)".to_owned());
    let bytes = axum::body::to_bytes(Body::new(response.into_body()), 4096).await.unwrap();
    let text = String::from_utf8_lossy(&bytes);
    let text = text.lines().next().unwrap_or("").trim().to_owned();
    let text = if text.starts_with("data:") || text.starts_with("id:") { "event stream: the request was served".to_owned() } else if text.is_empty() { "(empty body)".to_owned() } else { text };
    println!("{label}");
    println!("    status:       {status}");
    println!("    Retry-After:  {retry_after}");
    println!("    body:         {text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn demo() {
    let store = TestStore::with_session();
    store.hold_first_load.store(true, Ordering::SeqCst);
    store.failing_deletes.store(1, Ordering::SeqCst);
    let (service, _manager) = service(&store);
    let deleting = tokio::spawn({ let service = service.clone(); async move { service.handle(delete()).await } });
    store.first_load_started.notified().await;
    let waiting = tokio::spawn({ let service = service.clone(); async move { service.handle(list_tools()).await } });
    tokio::time::sleep(Duration::from_millis(200)).await;
    store.release_first_load.notify_one();
    println!("Setup: a request arrives while a DELETE holds the session; the mock");
    println!("       store's delete then fails");
    println!();
    show("DELETE", deleting.await.unwrap()).await;
    println!();
    show("Request waiting on that DELETE", waiting.await.unwrap()).await;
}
