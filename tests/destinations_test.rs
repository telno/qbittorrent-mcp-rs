use qbittorrent_mcp_rs::client::QBitClient;
use qbittorrent_mcp_rs::config::validate_destinations;
use qbittorrent_mcp_rs::server::mcp::{JsonRpcRequest, McpServer};
use serde_json::{Value, json};
use std::collections::HashMap;
use wiremock::matchers::{body_string_contains, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn dests() -> std::collections::BTreeMap<String, String> {
    let mut raw = HashMap::new();
    raw.insert("TV".to_string(), "/mnt/hgfs/Incoming/TV/".to_string());
    raw.insert("Movies".to_string(), "/mnt/hgfs/Incoming/Movies".to_string());
    validate_destinations(&raw).unwrap()
}

fn server_for(mock: &MockServer) -> McpServer {
    let mut clients = HashMap::new();
    clients.insert("default".to_string(), QBitClient::new_no_auth(mock.uri(), false));
    McpServer::new(clients, false).with_destinations(dests())
}

async fn call(server: &McpServer, method: &str, params: Value) -> anyhow::Result<Value> {
    server
        .handle_request(JsonRpcRequest {
            jsonrpc: "2.0".into(),
            method: method.into(),
            params: Some(params),
            id: Some(json!(1)),
        })
        .await
}

#[test]
fn validation_rejects_unsafe_destinations() {
    let bad = |name: &str, path: &str| {
        let mut m = HashMap::new();
        m.insert(name.to_string(), path.to_string());
        validate_destinations(&m).is_err()
    };
    assert!(bad("x", "relative/dir"));
    assert!(bad("x", "/mnt/../etc"));
    assert!(bad("", "/mnt/a"));
    let mut m = HashMap::new();
    m.insert("TV".to_string(), "/a".to_string());
    m.insert("tv".to_string(), "/b".to_string());
    assert!(validate_destinations(&m).is_err());
    assert_eq!(dests()["TV"], "/mnt/hgfs/Incoming/TV");
}

#[tokio::test]
async fn schema_requires_destination_and_drops_free_paths() {
    let mock = MockServer::start().await;
    let server = server_for(&mock);
    let res = call(&server, "tools/list", json!({})).await.unwrap();
    let tools = res["tools"].as_array().unwrap();
    let add = tools.iter().find(|t| t["name"] == "add_torrent").unwrap();
    assert_eq!(add["inputSchema"]["required"], json!(["url", "destination"]));
    assert_eq!(add["inputSchema"]["properties"]["destination"]["enum"], json!(["Movies", "TV"]));
    assert!(add["inputSchema"]["properties"].get("save_path").is_none());
    assert!(add["inputSchema"]["properties"].get("category").is_none());
    assert!(tools.iter().any(|t| t["name"] == "list_destinations"));
}

#[tokio::test]
async fn add_torrent_uses_configured_path() {
    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v2/torrents/add"))
        .and(body_string_contains("/mnt/hgfs/Incoming/TV"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock)
        .await;
    let server = server_for(&mock);
    let params = json!({ "name": "add_torrent", "arguments": { "url": "magnet:?xt=urn:btih:abc", "destination": "tv" } });
    call(&server, "tools/call", params).await.unwrap();
}

#[tokio::test]
async fn add_torrent_rejects_bad_requests_without_calling_qbittorrent() {
    let mock = MockServer::start().await;
    Mock::given(method("POST")).respond_with(ResponseTemplate::new(200)).expect(0).mount(&mock).await;
    let server = server_for(&mock);
    for args in [
        json!({ "url": "magnet:?x" }),
        json!({ "url": "magnet:?x", "destination": "Elsewhere" }),
        json!({ "url": "magnet:?x", "destination": "TV", "save_path": "/etc" }),
        json!({ "url": "magnet:?x", "destination": "TV", "category": "x" }),
    ] {
        let r = call(&server, "tools/call", json!({ "name": "add_torrent", "arguments": args })).await;
        assert!(r.is_err(), "{:?}", r);
    }
}

#[tokio::test]
async fn disabled_tools_are_hidden_and_refused() {
    let mock = MockServer::start().await;
    Mock::given(method("POST")).respond_with(ResponseTemplate::new(200)).expect(0).mount(&mock).await;
    let server = server_for(&mock)
        .with_disabled_tools(["set_app_preferences".to_string(), "shutdown_app".to_string()]);
    let res = call(&server, "tools/list", json!({})).await.unwrap();
    let names: Vec<&str> = res["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert!(!names.contains(&"set_app_preferences"));
    assert!(!names.contains(&"shutdown_app"));
    assert!(names.contains(&"search_torrents"));
    for tool in ["shutdown_app", "set_app_preferences"] {
        let r = call(&server, "tools/call", json!({ "name": tool, "arguments": {} })).await;
        assert!(r.is_err(), "{tool} should be refused");
    }
}

#[tokio::test]
async fn queue_actions_call_the_matching_endpoint() {
    let mock = MockServer::start().await;
    for (action, endpoint) in [
        ("queue_top", "topPrio"),
        ("queue_bottom", "bottomPrio"),
        ("queue_up", "increasePrio"),
        ("queue_down", "decreasePrio"),
    ] {
        Mock::given(method("POST"))
            .and(path(format!("/api/v2/torrents/{endpoint}")))
            .and(body_string_contains("hashes=abc"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&mock)
            .await;
        let server = server_for(&mock);
        let params = json!({ "name": "manage_torrents", "arguments": { "hashes": "abc", "action": action } });
        call(&server, "tools/call", params).await.unwrap();
    }
}
