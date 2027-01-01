//! A cursor issued for one RMCP list must not enable pagination of the other,
//! and a first request cannot be validated by the cursor its own response issues.
use rmcp::{
    handler::server::router::Router,
    model::{
        ErrorCode, ListPromptsResult, ListToolsResult, PaginatedRequestParams, ServerCapabilities,
        ServerConfig,
    },
    service::RequestContext,
    RoleServer, ServerHandler, ServiceExt,
};

/// Bound on each wait, so a request that ends early fails the test instead of
/// leaving it waiting.
const WAIT: std::time::Duration = std::time::Duration::from_secs(10);

struct Lists {
    paginate_tools: bool,
}

impl ServerHandler for Lists {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(
            ServerCapabilities::builder()
                .enable_tools()
                .enable_prompts()
                .build(),
        )
    }

    async fn list_tools(
        &self,
        _: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, rmcp::ErrorData> {
        Ok(ListToolsResult {
            next_cursor: self.paginate_tools.then(|| "next".into()),
            ..Default::default()
        })
    }

    async fn list_prompts(
        &self,
        _: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> Result<ListPromptsResult, rmcp::ErrorData> {
        Ok(ListPromptsResult {
            next_cursor: (!self.paginate_tools).then(|| "next".into()),
            ..Default::default()
        })
    }
}

#[tokio::test]
async fn pagination_is_scoped_to_the_list_that_issued_the_cursor() {
    for paginate_tools in [true, false] {
        let mut router = Router::new(Lists { paginate_tools });
        router.tool_router.transparent_when_not_found = true;
        let (server_io, client_io) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            router
                .serve(server_io)
                .await
                .unwrap()
                .waiting()
                .await
                .unwrap();
        });
        let client = ().serve(client_io).await.unwrap();
        let cursor = if paginate_tools {
            client.list_tools(None).await.unwrap().next_cursor
        } else {
            client.list_prompts(None).await.unwrap().next_cursor
        };
        assert_eq!(cursor.as_deref(), Some("next"));
        let params = Some(PaginatedRequestParams::default().with_cursor(cursor));
        let error = if paginate_tools {
            client.list_prompts(params).await.unwrap_err()
        } else {
            client.list_tools(params).await.unwrap_err()
        };
        assert!(
            matches!(error, rmcp::ServiceError::McpError(e) if e.code == ErrorCode::INVALID_PARAMS)
        );
        client.cancel().await.unwrap();
        server.await.unwrap();
    }
}

struct AlwaysPaginates;

impl ServerHandler for AlwaysPaginates {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(
            ServerCapabilities::builder()
                .enable_tools()
                .enable_prompts()
                .build(),
        )
    }

    // Ignores the request cursor and always returns page one with a next cursor.
    async fn list_tools(
        &self,
        _: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, rmcp::ErrorData> {
        Ok(ListToolsResult {
            next_cursor: Some("next".into()),
            ..Default::default()
        })
    }

    async fn list_prompts(
        &self,
        _: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> Result<ListPromptsResult, rmcp::ErrorData> {
        Ok(ListPromptsResult {
            next_cursor: Some("next".into()),
            ..Default::default()
        })
    }
}

fn is_invalid_params(error: rmcp::ServiceError) -> bool {
    matches!(error, rmcp::ServiceError::McpError(e) if e.code == ErrorCode::INVALID_PARAMS)
}

#[tokio::test]
async fn an_unsolicited_first_cursor_is_rejected_even_if_the_response_paginates() {
    let mut router = Router::new(AlwaysPaginates);
    router.tool_router.transparent_when_not_found = true;
    let (server_io, client_io) = tokio::io::duplex(4096);
    let server = tokio::spawn(async move {
        router
            .serve(server_io)
            .await
            .unwrap()
            .waiting()
            .await
            .unwrap();
    });
    let client = ().serve(client_io).await.unwrap();
    let forged = || Some(PaginatedRequestParams::default().with_cursor(Some("forged".into())));

    assert!(is_invalid_params(
        client.list_tools(forged()).await.unwrap_err()
    ));
    assert!(is_invalid_params(
        client.list_prompts(forged()).await.unwrap_err()
    ));

    // A rejected request records nothing, so a normal first page and its
    // continuation still work.
    let tools_cursor = client.list_tools(None).await.unwrap().next_cursor;
    assert_eq!(tools_cursor.as_deref(), Some("next"));
    client
        .list_tools(Some(
            PaginatedRequestParams::default().with_cursor(tools_cursor),
        ))
        .await
        .unwrap();
    let prompts_cursor = client.list_prompts(None).await.unwrap().next_cursor;
    assert_eq!(prompts_cursor.as_deref(), Some("next"));
    client
        .list_prompts(Some(
            PaginatedRequestParams::default().with_cursor(prompts_cursor),
        ))
        .await
        .unwrap();

    client.cancel().await.unwrap();
    server.await.unwrap();
}

/// Holds any request that carries a cursor until `release` is notified, then
/// answers page one with a next cursor regardless of the cursor it was sent.
struct HoldsCursorRequests {
    entered: std::sync::Arc<tokio::sync::Notify>,
    release: std::sync::Arc<tokio::sync::Notify>,
}

impl HoldsCursorRequests {
    async fn hold_if_cursor(&self, params: &Option<PaginatedRequestParams>) {
        if params.as_ref().and_then(|p| p.cursor.as_ref()).is_some() {
            self.entered.notify_one();
            self.release.notified().await;
        }
    }
}

impl ServerHandler for HoldsCursorRequests {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(
            ServerCapabilities::builder()
                .enable_tools()
                .enable_prompts()
                .build(),
        )
    }

    async fn list_tools(
        &self,
        params: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, rmcp::ErrorData> {
        self.hold_if_cursor(&params).await;
        Ok(ListToolsResult {
            next_cursor: Some("next".into()),
            ..Default::default()
        })
    }

    async fn list_prompts(
        &self,
        params: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> Result<ListPromptsResult, rmcp::ErrorData> {
        self.hold_if_cursor(&params).await;
        Ok(ListPromptsResult {
            next_cursor: Some("next".into()),
            ..Default::default()
        })
    }
}

#[tokio::test]
async fn a_first_page_finishing_during_an_unsolicited_cursor_request_does_not_validate_it() {
    for tools in [true, false] {
        let entered = std::sync::Arc::new(tokio::sync::Notify::new());
        let release = std::sync::Arc::new(tokio::sync::Notify::new());
        let mut router = Router::new(HoldsCursorRequests {
            entered: entered.clone(),
            release: release.clone(),
        });
        router.tool_router.transparent_when_not_found = true;
        let (server_io, client_io) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            router
                .serve(server_io)
                .await
                .unwrap()
                .waiting()
                .await
                .unwrap();
        });
        let client = ().serve(client_io).await.unwrap();
        let forged = Some(PaginatedRequestParams::default().with_cursor(Some("forged".into())));

        let unsolicited = async {
            if tools {
                client.list_tools(forged).await.map(|_| ())
            } else {
                client.list_prompts(forged).await.map(|_| ())
            }
        };
        // While the unsolicited request is held inside the handler, a
        // legitimate first page completes and records that the list paginates.
        let kind = if tools { "tools" } else { "prompts" };
        let first_page = async {
            // An unsolicited request rejected before the handler never
            // signals `entered`.
            tokio::time::timeout(WAIT, entered.notified())
                .await
                .unwrap_or_else(|_| {
                    panic!("{kind}: the unsolicited request never reached the handler")
                });
            let cursor = if tools {
                client.list_tools(None).await.unwrap().next_cursor
            } else {
                client.list_prompts(None).await.unwrap().next_cursor
            };
            assert_eq!(cursor.as_deref(), Some("next"));
            release.notify_one();
        };
        let (result, ()) =
            tokio::time::timeout(WAIT, async { tokio::join!(unsolicited, first_page) })
                .await
                .unwrap_or_else(|_| panic!("{kind}: the two list requests did not finish"));

        assert!(is_invalid_params(result.unwrap_err()));
        client.cancel().await.unwrap();
        server.await.unwrap();
    }
}
