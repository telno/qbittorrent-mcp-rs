#![allow(clippy::collapsible_if)]
use axum::http::StatusCode;
use axum::{
    Json, Router,
    extract::{ConnectInfo, Query, Request, State},
    middleware::{self, Next},
    response::{
        IntoResponse, Response,
        sse::{Event, Sse},
    },
    routing::{get, post},
};
use dashmap::DashMap;
use futures::stream::Stream;
use serde::Deserialize;
use std::{
    collections::HashMap,
    convert::Infallible,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tower_http::trace::TraceLayer;
use tracing::{debug, error, info};
use uuid::Uuid;

use crate::server::mcp::{JsonRpcError, JsonRpcRequest, JsonRpcResponse, McpServer};

#[derive(Clone)]
struct AppState {
    mcp_server: McpServer,
    sessions: Arc<DashMap<String, mpsc::Sender<Result<Event, Infallible>>>>,
    auth_token: Option<String>,
}

#[derive(Deserialize)]
struct MessageParams {
    session_id: String,
}

/// An IP network such as `192.168.0.0/24`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    network: IpAddr,
    prefix: u8,
}

impl Cidr {
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        let s = s.trim();
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let network: IpAddr = addr
            .parse()
            .map_err(|_| anyhow::anyhow!("Invalid IP address in CIDR '{}'", s))?;
        let max = if network.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(p) => p
                .parse::<u8>()
                .ok()
                .filter(|p| *p <= max)
                .ok_or_else(|| anyhow::anyhow!("Invalid prefix length in CIDR '{}'", s))?,
            None => max,
        };
        Ok(Self { network, prefix })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        // An IPv4 client on a dual-stack socket shows up as ::ffff:a.b.c.d.
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
            v4 => v4,
        };
        match (self.network, ip) {
            (IpAddr::V4(n), IpAddr::V4(i)) => {
                let mask = u32::MAX.checked_shl(32 - self.prefix as u32).unwrap_or(0);
                u32::from(n) & mask == u32::from(i) & mask
            }
            (IpAddr::V6(n), IpAddr::V6(i)) => {
                let mask = u128::MAX.checked_shl(128 - self.prefix as u32).unwrap_or(0);
                u128::from(n) & mask == u128::from(i) & mask
            }
            _ => false,
        }
    }
}

/// Parses a comma-separated list of CIDRs. Fails on an empty list.
pub fn parse_cidrs(list: &str) -> anyhow::Result<Vec<Cidr>> {
    let cidrs = list
        .split(',')
        .filter(|s| !s.trim().is_empty())
        .map(Cidr::parse)
        .collect::<anyhow::Result<Vec<_>>>()?;
    if cidrs.is_empty() {
        anyhow::bail!("http_allowed_cidrs must list at least one CIDR");
    }
    Ok(cidrs)
}

/// Builds the router with no IP allowlist.
pub async fn create_router(mcp_server: McpServer, auth_token: Option<String>) -> Router {
    create_router_with_acl(mcp_server, auth_token, Vec::new()).await
}

/// Builds the router. A non-empty `allowed` list rejects any peer outside it with 403,
/// before the auth token is checked.
pub async fn create_router_with_acl(
    mcp_server: McpServer,
    auth_token: Option<String>,
    allowed: Vec<Cidr>,
) -> Router {
    let state = AppState {
        mcp_server,
        sessions: Arc::new(DashMap::new()),
        auth_token,
    };

    let mut app = Router::new()
        .route("/sse", get(sse_handler))
        .route("/message", post(message_handler))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ));

    if !allowed.is_empty() {
        let allowed = Arc::new(allowed);
        app = app.layer(middleware::from_fn(move |req: Request, next: Next| {
            let allowed = allowed.clone();
            async move { acl_middleware(allowed, req, next).await }
        }));
    }

    app.layer(TraceLayer::new_for_http()).with_state(state)
}

pub async fn run_http_server(
    mcp_server: McpServer,
    host: &str,
    port: u16,
    auth_token: Option<String>,
) -> anyhow::Result<()> {
    run_http_server_with_acl(mcp_server, host, port, auth_token, Vec::new()).await
}

pub async fn run_http_server_with_acl(
    mcp_server: McpServer,
    host: &str,
    port: u16,
    auth_token: Option<String>,
    allowed: Vec<Cidr>,
) -> anyhow::Result<()> {
    let app = create_router_with_acl(mcp_server, auth_token, allowed).await;

    let addr = format!("{}:{}", host, port);
    info!("Starting HTTP MCP Server on {}", addr);

    let listener = tokio::net::TcpListener::bind(&addr).await?;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;

    Ok(())
}

async fn acl_middleware(
    allowed: Arc<Vec<Cidr>>,
    req: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip());
    debug!("ACL check for peer {:?}", peer);
    match peer {
        Some(ip) if allowed.iter().any(|c| c.contains(ip)) => Ok(next.run(req).await),
        Some(ip) => {
            debug!("Rejected connection from {}", ip);
            Err(StatusCode::FORBIDDEN)
        }
        None => Err(StatusCode::FORBIDDEN),
    }
}

/// Compares without returning early on the first differing byte.
fn token_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

async fn sse_handler(
    State(state): State<AppState>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let session_id = Uuid::new_v4().to_string();
    let (tx, rx) = mpsc::channel(100);

    state.sessions.insert(session_id.clone(), tx.clone());

    info!("New SSE session connected: {}", session_id);

    // Send the endpoint event immediately
    let endpoint_url = format!("/message?session_id={}", session_id);
    let _ = tx
        .send(Ok(Event::default().event("endpoint").data(endpoint_url)))
        .await;

    // Create a stream that removes the session on drop
    let stream = ReceiverStream::new(rx);

    Sse::new(stream)
        .keep_alive(axum::response::sse::KeepAlive::new().interval(Duration::from_secs(15)))
}

async fn message_handler(
    State(state): State<AppState>,
    Query(params): Query<MessageParams>,
    Json(req): Json<JsonRpcRequest>,
) -> impl IntoResponse {
    let session_id = params.session_id;

    let tx = if let Some(sender) = state.sessions.get(&session_id) {
        sender.clone()
    } else {
        return (axum::http::StatusCode::NOT_FOUND, "Session not found").into_response();
    };

    let mcp = state.mcp_server.clone();

    tokio::spawn(async move {
        let req_id = req.id.clone();
        debug!(
            "Received HTTP request for session {}: {:?}",
            session_id, req
        );

        let resp = mcp.handle_request(req).await;

        if let Some(id) = req_id {
            let json_resp = match resp {
                Ok(result) => JsonRpcResponse {
                    jsonrpc: "2.0".to_string(),
                    id: Some(id),
                    result: Some(result),
                    error: None,
                },
                Err(e) => JsonRpcResponse {
                    jsonrpc: "2.0".to_string(),
                    id: Some(id),
                    result: None,
                    error: Some(JsonRpcError {
                        code: -32603,
                        message: e.to_string(),
                        data: None,
                    }),
                },
            };

            if let Ok(data) = serde_json::to_string(&json_resp) {
                // Send response as 'message' event
                if let Err(e) = tx
                    .send(Ok(Event::default().event("message").data(data)))
                    .await
                {
                    error!("Failed to send SSE event to session {}: {}", session_id, e);
                }
            }

            // Check for notifications
            if mcp.check_notification() {
                let notification = serde_json::json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/tools/list_changed"
                });
                if let Ok(data) = serde_json::to_string(&notification) {
                    if let Err(e) = tx
                        .send(Ok(Event::default().event("message").data(data)))
                        .await
                    {
                        error!(
                            "Failed to send notification to session {}: {}",
                            session_id, e
                        );
                    }
                }
            }
        }
    });

    // Return 202 Accepted immediately
    (axum::http::StatusCode::ACCEPTED, "Accepted").into_response()
}

async fn auth_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    if let Some(ref token) = state.auth_token {
        // 1. Check Header
        if let Some(auth_header) = req.headers().get("Authorization") {
            if let Ok(auth_str) = auth_header.to_str() {
                if auth_str.strip_prefix("Bearer ").is_some_and(|t| token_eq(t, token)) {
                    return Ok(next.run(req).await);
                }
            }
        }

        // 2. Check Query Param
        if let Some(query) = req.uri().query() {
            let params: HashMap<String, String> = url::form_urlencoded::parse(query.as_bytes())
                .into_owned()
                .collect();

            if let Some(t) = params.get("token") {
                if token_eq(t, token) {
                    return Ok(next.run(req).await);
                }
            }
        }

        return Err(StatusCode::UNAUTHORIZED);
    }

    Ok(next.run(req).await)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_matches_lan_and_loopback() {
        let lan = Cidr::parse("192.168.0.0/24").unwrap();
        assert!(lan.contains("192.168.0.42".parse().unwrap()));
        assert!(!lan.contains("192.168.1.42".parse().unwrap()));
        assert!(!lan.contains("10.0.0.1".parse().unwrap()));
        assert!(lan.contains("::ffff:192.168.0.9".parse().unwrap()));
        let lo = Cidr::parse("127.0.0.0/8").unwrap();
        assert!(lo.contains("127.0.0.1".parse().unwrap()));
        let lo6 = Cidr::parse("::1/128").unwrap();
        assert!(lo6.contains("::1".parse().unwrap()));
        assert!(!lo6.contains("::2".parse().unwrap()));
        assert!(Cidr::parse("0.0.0.0/0").unwrap().contains("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn cidr_rejects_bad_input() {
        assert!(Cidr::parse("192.168.0.0/33").is_err());
        assert!(Cidr::parse("nonsense").is_err());
        assert!(parse_cidrs("").is_err());
        assert_eq!(parse_cidrs("127.0.0.0/8, 192.168.0.0/24").unwrap().len(), 2);
    }

    #[test]
    fn token_comparison() {
        assert!(token_eq("abc", "abc"));
        assert!(!token_eq("abc", "abd"));
        assert!(!token_eq("abc", "abcd"));
    }
}

