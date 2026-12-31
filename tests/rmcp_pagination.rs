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
