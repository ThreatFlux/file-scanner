//! A DELETE must not be undone by a restore that loaded the session from the
//! external store while the DELETE was still running.
use std::{
    collections::HashMap,
    future::Future,
    pin::Pin,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use axum::body::Body;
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

struct Handler;

impl ServerHandler for Handler {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
    }
}

type StoreFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, SessionStoreError>> + Send + 'a>>;

/// Holds the first load (the DELETE's existence check) until `release_delete`,
/// and holds every later load after it has read the state until `release_reader`.
#[derive(Default)]
struct GatedStore {
    sessions: Mutex<HashMap<String, SessionState>>,
    loads: AtomicUsize,
    delete_loading: Notify,
    release_delete: Notify,
    release_reader: Notify,
}

impl SessionStore for GatedStore {
    fn load<'a, 'b, 'c>(&'a self, session_id: &'b str) -> StoreFuture<'c, Option<SessionState>>
    where
        'a: 'c,
        'b: 'c,
        Self: 'c,
    {
        Box::pin(async move {
            if self.loads.fetch_add(1, Ordering::SeqCst) == 0 {
                self.delete_loading.notify_one();
                self.release_delete.notified().await;
                return Ok(self.sessions.lock().unwrap().get(session_id).cloned());
            }
            let state = self.sessions.lock().unwrap().get(session_id).cloned();
            self.release_reader.notified().await;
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
            self.sessions.lock().unwrap().remove(session_id);
            Ok(())
        })
    }
}

fn request(method: &str, body: Body) -> axum::http::Request<Body> {
    axum::http::Request::builder()
        .method(method)
        .uri("http://localhost/mcp")
        .header(axum::http::header::HOST, "localhost")
        .header(
            axum::http::header::ACCEPT,
            "application/json, text/event-stream",
        )
        .header(axum::http::header::CONTENT_TYPE, "application/json")
        .header("Mcp-Session-Id", SESSION)
        .body(body)
        .unwrap()
}

#[tokio::test]
async fn a_restore_that_overlaps_a_delete_does_not_bring_the_session_back() {
    let store = Arc::new(GatedStore::default());
    store.sessions.lock().unwrap().insert(
        SESSION.to_owned(),
        SessionState::new(InitializeRequestParams::default()),
    );
    let manager = Arc::new(LocalSessionManager::default());
    let mut config = StreamableHttpServerConfig::default();
    config.session_store = Some(store.clone());
    let service = StreamableHttpService::new(|| Ok(Handler), manager.clone(), config);

    // The DELETE passes its restore check and stops in its store lookup.
    let delete = tokio::spawn({
        let service = service.clone();
        async move {
            service
                .handle(request("DELETE", Body::empty()))
                .await
                .status()
        }
    });
    store.delete_loading.notified().await;

    // A request for the same session starts while the DELETE is stopped. Without
    // a reservation it loads the stored state and stops before restoring it.
    let reader = tokio::spawn({
        let service = service.clone();
        async move {
            let body = Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#);
            service.handle(request("POST", body)).await.status()
        }
    });
    tokio::time::sleep(Duration::from_millis(200)).await;

    store.release_delete.notify_one();
    let delete_status = tokio::time::timeout(Duration::from_secs(10), delete)
        .await
        .expect("DELETE finished")
        .unwrap();
    assert_eq!(delete_status, axum::http::StatusCode::ACCEPTED);

    store.release_reader.notify_one();
    tokio::time::timeout(Duration::from_secs(10), reader)
        .await
        .expect("reader finished")
        .unwrap();

    let id: SessionId = SESSION.into();
    assert!(
        !manager.has_session(&id).await.unwrap(),
        "the deleted session was restored"
    );
    assert!(store.sessions.lock().unwrap().is_empty());
}
