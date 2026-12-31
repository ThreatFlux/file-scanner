//! Client-visible DELETE behavior with a mock session store whose delete fails.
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
        StreamableHttpServerConfig, StreamableHttpService,
    },
    ServerHandler,
};
use tokio::sync::Notify;

const SESSION: &str = "redacted-session";

struct Handler;
impl ServerHandler for Handler {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
    }
}

type StoreFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, SessionStoreError>> + Send + 'a>>;

#[derive(Default)]
struct MockStore {
    sessions: Mutex<HashMap<String, SessionState>>,
    loads: AtomicUsize,
    hold_first_load: AtomicBool,
    first_load_started: Notify,
    release_first_load: Notify,
    failing_deletes: AtomicUsize,
}

impl MockStore {
    fn with_session(failing_deletes: usize, hold_first_load: bool) -> Arc<Self> {
        let store = Arc::new(Self::default());
        store.sessions.lock().unwrap().insert(
            SESSION.to_owned(),
            SessionState::new(InitializeRequestParams::default()),
        );
        store.failing_deletes.store(failing_deletes, Ordering::SeqCst);
        store.hold_first_load.store(hold_first_load, Ordering::SeqCst);
        store
    }
    fn stored(&self) -> &'static str {
        if self.sessions.lock().unwrap().contains_key(SESSION) {
            "still in the store"
        } else {
            "gone from the store"
        }
    }
}

impl SessionStore for MockStore {
    fn load<'a, 'b, 'c>(&'a self, id: &'b str) -> StoreFuture<'c, Option<SessionState>>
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
            Ok(self.sessions.lock().unwrap().get(id).cloned())
        })
    }
    fn store<'a, 'b, 'c, 'd>(&'a self, id: &'b str, s: &'c SessionState) -> StoreFuture<'d, ()>
    where
        'a: 'd,
        'b: 'd,
        'c: 'd,
        Self: 'd,
    {
        Box::pin(async move {
            self.sessions.lock().unwrap().insert(id.to_owned(), s.clone());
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
            let fail = self
                .failing_deletes
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok();
            if fail {
                return Err("mock store unavailable".into());
            }
            self.sessions.lock().unwrap().remove(id);
            Ok(())
        })
    }
}

fn service(store: &Arc<MockStore>) -> StreamableHttpService<Handler, LocalSessionManager> {
    let mut config = StreamableHttpServerConfig::default();
    config.session_store = Some(store.clone());
    StreamableHttpService::new(|| Ok(Handler), Arc::new(LocalSessionManager::default()), config)
}

fn request(method: &str, body: Body) -> http::Request<Body> {
    http::Request::builder()
        .method(method)
        .uri("http://localhost/mcp")
        .header(http::header::HOST, "localhost")
        .header(http::header::ACCEPT, "application/json, text/event-stream")
        .header(http::header::CONTENT_TYPE, "application/json")
        .header("Mcp-Session-Id", SESSION)
        .body(body)
        .unwrap()
}

fn delete() -> http::Request<Body> {
    request("DELETE", Body::empty())
}

fn list_tools() -> http::Request<Body> {
    request(
        "POST",
        Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#),
    )
}

async fn show(label: &str, response: http::Response<impl http_body::Body<Data = axum::body::Bytes, Error = std::convert::Infallible> + Send + 'static>) {
    let status = response.status();
    let bytes = axum::body::to_bytes(Body::new(response.into_body()), 4096)
        .await
        .unwrap();
    let text = String::from_utf8_lossy(&bytes);
    let text = text.lines().next().unwrap_or("").trim();
    let text = if text.starts_with("data:") || text.starts_with("id:") { "event stream: the request was served".to_owned() } else { text.to_owned() };
    let text = if text.len() > 90 { format!("{}...", &text[..90]) } else { text };
    println!("{label:<34} {status}  {}", if text.is_empty() { "(empty body)".into() } else { text });
}

#[tokio::test(flavor = "multi_thread")]
async fn demo() {
    println!("Flow 1: DELETE while the store's delete fails, then a retry");
    let store = MockStore::with_session(1, false);
    let svc = service(&store);
    show("  DELETE", svc.handle(delete()).await).await;
    println!("  session after DELETE:             {}", store.stored());
    show("  next request (tools/list)", svc.handle(list_tools()).await).await;
    show("  DELETE again (store works)", svc.handle(delete()).await).await;
    println!("  session after retry:              {}", store.stored());

    println!();
    println!("Flow 2: a request waiting on that DELETE");
    let store = MockStore::with_session(1, true);
    let svc = service(&store);
    let deleting = tokio::spawn({
        let svc = svc.clone();
        async move { svc.handle(delete()).await }
    });
    store.first_load_started.notified().await;
    let waiting = tokio::spawn({
        let svc = svc.clone();
        async move { svc.handle(list_tools()).await }
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    store.release_first_load.notify_one();
    show("  DELETE", deleting.await.unwrap()).await;
    show("  waiting request (tools/list)", waiting.await.unwrap()).await;
    println!("  session afterwards:               {}", store.stored());
}
