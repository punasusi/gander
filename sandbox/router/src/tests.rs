use super::*;
use std::path::Path;

/// An upstream that reports what reached it, and redirects `/redirect` elsewhere.
async fn upstream(request: Request) -> Response {
    if request.uri().path() == "/redirect" {
        return Response::builder()
            .status(StatusCode::FOUND)
            .header("location", "http://127.0.0.1:1/elsewhere")
            .body(Body::empty())
            .unwrap();
    }
    let headers: serde_json::Map<String, serde_json::Value> = request
        .headers()
        .iter()
        .map(|(name, value)| (name.to_string(), value.to_str().unwrap_or("").into()))
        .collect();
    let seen = serde_json::json!({
        "method": request.method().as_str(),
        "path": request.uri().path(),
        "query": request.uri().query(),
        "headers": headers,
    });
    Response::builder()
        .header("content-type", "application/json")
        .header("set-cookie", "upstream=1")
        .body(Body::from(seen.to_string()))
        .unwrap()
}

async fn serve(app: axum::Router) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    address
}

/// A router with one route, `/llm`, that allows POST under /v1/messages and GET
/// /redirect, and injects the secret kept in `secret`.
async fn router(secret: &Path) -> String {
    let upstream = serve(axum::Router::new().fallback(upstream)).await;
    let config: Config = toml::from_str(&format!(
        r#"
        listen = "127.0.0.1:0"
        [[route]]
        name = "llm"
        prefix = "/llm"
        upstream = "http://{upstream}"
        allow = [
            {{ methods = ["POST"], path_prefix = "/v1/messages" }},
            {{ methods = ["GET"], path_prefix = "/redirect" }},
        ]
        inject = [{{ header = "authorization", value_prefix = "Bearer ", file = "{}" }}]
        "#,
        secret.display()
    ))
    .unwrap();
    format!("http://{}", serve(app(config).unwrap()).await)
}

fn secret_file(name: &str, secret: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "goose-sandbox-router-{}-{name}",
        std::process::id()
    ));
    std::fs::write(&path, secret).unwrap();
    path
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

#[tokio::test]
async fn swaps_the_sandbox_credentials_for_the_real_one() {
    let secret = secret_file("swap", "real-secret\n");
    let router = router(&secret).await;
    let seen: serde_json::Value = client()
        .post(format!("{router}/llm/v1/messages?beta=true"))
        .header("authorization", "Bearer placeholder")
        .header("x-api-key", "placeholder")
        .header("cookie", "session=1")
        .header("anthropic-beta", "oauth-2025-04-20")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(seen["path"], "/v1/messages");
    assert_eq!(seen["query"], "beta=true");
    assert_eq!(seen["headers"]["authorization"], "Bearer real-secret");
    assert_eq!(seen["headers"]["anthropic-beta"], "oauth-2025-04-20");
    assert!(seen["headers"].get("x-api-key").is_none());
    assert!(seen["headers"].get("cookie").is_none());
}

#[tokio::test]
async fn refuses_what_no_rule_allows() {
    let secret = secret_file("refuse", "real-secret");
    let router = router(&secret).await;
    let client = client();
    let status = |method: reqwest::Method, path: &str| {
        let request = client.request(method, format!("{router}{path}"));
        async move { request.send().await.unwrap().status() }
    };
    use reqwest::Method;
    assert_eq!(status(Method::POST, "/llm/v1/messages").await, 200);
    assert_eq!(status(Method::POST, "/llm/v1/messages/batches").await, 200);
    assert_eq!(status(Method::GET, "/llm/v1/messages").await, 403);
    assert_eq!(status(Method::POST, "/llm/v1/models").await, 403);
    assert_eq!(status(Method::POST, "/llm/v1/messagesX").await, 403);
    assert_eq!(status(Method::POST, "/llm").await, 403);
    assert_eq!(status(Method::POST, "/other/v1/messages").await, 403);
    assert_eq!(status(Method::POST, "/llmX/v1/messages").await, 403);
}

#[tokio::test]
async fn hands_a_redirect_back_instead_of_following_it() {
    let secret = secret_file("redirect", "real-secret");
    let router = router(&secret).await;
    let response = client()
        .get(format!("{router}/llm/redirect"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 302);
}

#[tokio::test]
async fn reads_the_secret_again_on_every_request() {
    let secret = secret_file("rotate", "first");
    let router = router(&secret).await;
    let authorization = || async {
        let seen: serde_json::Value = client()
            .post(format!("{router}/llm/v1/messages"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        seen["headers"]["authorization"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_eq!(authorization().await, "Bearer first");
    std::fs::write(&secret, "second").unwrap();
    assert_eq!(authorization().await, "Bearer second");
}

#[tokio::test]
async fn sends_nothing_upstream_without_the_secret() {
    let secret = secret_file("missing", "real-secret");
    let router = router(&secret).await;
    std::fs::remove_file(&secret).unwrap();
    let response = client()
        .post(format!("{router}/llm/v1/messages"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 502);
    let body = response.text().await.unwrap();
    assert!(body.contains("credential for route 'llm' is unavailable"));
}

#[tokio::test]
async fn keeps_upstream_cookies_from_the_sandbox() {
    let secret = secret_file("cookie", "real-secret");
    let router = router(&secret).await;
    let response = client()
        .post(format!("{router}/llm/v1/messages"))
        .send()
        .await
        .unwrap();
    assert!(response.headers().get("set-cookie").is_none());
}

#[test]
fn only_plain_paths_pass() {
    assert!(is_plain("/llm/v1/messages"));
    assert!(!is_plain("/llm/v1/messages/../models"));
    assert!(!is_plain("/llm/./v1/messages"));
    assert!(!is_plain("/llm//v1/messages"));
    assert!(!is_plain("/llm/v1/messages/%2e%2e/models"));
    assert!(!is_plain("/llm/v1\\messages"));
}

#[test]
fn a_prefix_matches_whole_segments_only() {
    assert!(under("/v1/messages", "/v1/messages"));
    assert!(under("/v1/messages/batches", "/v1/messages"));
    assert!(under("/v1/messages", "/v1/messages/"));
    assert!(!under("/v1/messagesX", "/v1/messages"));
    assert!(!under("/v1", "/v1/messages"));
}

#[test]
fn a_config_that_cannot_work_is_refused() {
    let parse = |route: &str| -> Result<(), String> {
        let config: Config =
            toml::from_str(&format!("listen = \"127.0.0.1:0\"\n[[route]]\n{route}"))
                .map_err(|error| error.to_string())?;
        config.check()
    };
    assert!(parse("name = \"a\"\nprefix = \"/a\"\nupstream = \"http://x\"").is_ok());
    assert!(parse("name = \"a\"\nprefix = \"/\"\nupstream = \"http://x\"").is_err());
    assert!(parse("name = \"a\"\nprefix = \"a\"\nupstream = \"http://x\"").is_err());
    assert!(parse(
        "name = \"a\"\nprefix = \"/a\"\nupstream = \"http://x\"\ninject = [{ header = \"x\" }]"
    )
    .is_err());
    assert!(parse("name = \"a\"\nprefix = \"/a\"\nupstream = \"http://x\"\ntypo = 1").is_err());
}
