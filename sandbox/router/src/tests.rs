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
    let (request, body) = request.into_parts();
    let body = axum::body::to_bytes(body, 1 << 20).await.unwrap();
    let seen = serde_json::json!({
        "method": request.method.as_str(),
        "path": request.uri.path(),
        "query": request.uri.query(),
        "headers": headers,
        "body_bytes": body.len(),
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
    format!(
        "http://{}",
        serve(app(super::router(config).unwrap(), Audience::Sandbox)).await
    )
}

/// A router with one proxy route for `example.test`, sent to a local upstream: GET
/// anywhere, and POST only where the path ends in /git-upload-pack. Returns the proxy's
/// address and the router's certificate authority.
async fn proxy(secret: &Path) -> (String, reqwest::Certificate) {
    let upstream = serve(axum::Router::new().fallback(upstream)).await;
    let config: Config = toml::from_str(&format!(
        r#"
        listen = "127.0.0.1:0"
        [[route]]
        name = "example"
        host = "example.test"
        upstream = "http://{upstream}"
        allow = [
            {{ methods = ["GET"], path_prefix = "/" }},
            {{ methods = ["POST"], path_prefix = "/", path_suffix = "/git-upload-pack" }},
        ]
        inject = [{{ header = "authorization", value_prefix = "Bearer ", file = "{}" }}]
        "#,
        secret.display()
    ))
    .unwrap();
    let router = super::router(config).unwrap();
    let authority = reqwest::Certificate::from_pem(router.authority.pem.as_bytes()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(super::proxy::serve(listener, router, Audience::Sandbox));
    (format!("http://{address}"), authority)
}

/// A client inside a sandbox: everything goes through the proxy, and only the router's
/// own authority is trusted.
fn sandboxed_client(proxy: &str, authority: reqwest::Certificate) -> reqwest::Client {
    reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(proxy).unwrap())
        .tls_built_in_root_certs(false)
        .add_root_certificate(authority)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

#[tokio::test]
async fn a_proxied_request_meets_the_route_of_the_host_it_connected_to() {
    let secret = secret_file("proxy", "real-secret");
    let (proxy, authority) = proxy(&secret).await;
    let client = sandboxed_client(&proxy, authority);

    let seen: serde_json::Value = client
        .get("https://example.test/org/repo/info/refs?service=git-upload-pack")
        .header("authorization", "Bearer placeholder")
        // A header cannot send the request to another site behind the same address.
        .header("host", "attacker.test")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(seen["path"], "/org/repo/info/refs");
    assert_eq!(seen["query"], "service=git-upload-pack");
    assert_eq!(seen["headers"]["authorization"], "Bearer real-secret");
    assert_ne!(seen["headers"]["host"], "attacker.test");

    let status = |method: reqwest::Method, path: &str| {
        let request = client.request(method, format!("https://example.test{path}"));
        async move { request.send().await.unwrap().status() }
    };
    use reqwest::Method;
    assert_eq!(status(Method::POST, "/org/repo/git-upload-pack").await, 200);
    assert_eq!(
        status(Method::POST, "/org/repo/git-receive-pack").await,
        403
    );
    assert_eq!(status(Method::DELETE, "/org/repo").await, 403);
}

#[tokio::test]
async fn the_proxy_refuses_a_host_no_route_names() {
    let secret = secret_file("proxy-refuse", "real-secret");
    let (proxy, authority) = proxy(&secret).await;
    let client = sandboxed_client(&proxy, authority);
    assert!(client.get("https://other.test/").send().await.is_err());
    // Plain HTTP through the proxy is not a CONNECT, so it is refused as well.
    let plain = client.get("http://example.test/").send().await;
    assert!(plain.is_err() || plain.unwrap().status() == 403);
}

#[tokio::test]
async fn a_client_that_does_not_trust_the_router_gets_nothing() {
    let secret = secret_file("proxy-trust", "real-secret");
    let (proxy, _authority) = proxy(&secret).await;
    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(&proxy).unwrap())
        .build()
        .unwrap();
    assert!(client.get("https://example.test/").send().await.is_err());
}

#[tokio::test]
async fn the_authority_is_offered_to_sandboxes() {
    let secret = secret_file("ca", "real-secret");
    let router = router(&secret).await;
    let pem = client()
        .get(format!("{router}/ca.pem"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(pem.starts_with("-----BEGIN CERTIFICATE-----"));
    assert!(!pem.contains("PRIVATE KEY"));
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
    assert!(parse("name = \"a\"\nprefix = \"/a\"").is_err());
    assert!(parse("name = \"a\"\nhost = \"github.com\"").is_ok());
    assert!(parse("name = \"a\"\nhost = \"*.github.com\"").is_err());
    assert!(parse("name = \"a\"\nhost = \"github.com\"\nprefix = \"/a\"").is_err());
    assert!(parse("name = \"a\"\nupstream = \"http://x\"").is_err());
}

fn limited_route(limit: &str) -> Route {
    toml::from_str(&format!(
        r#"
        name = "llm"
        prefix = "/llm"
        upstream = "http://127.0.0.1:1"
        limit = {limit}
        "#
    ))
    .unwrap()
}

fn sandbox(last: u8) -> IpAddr {
    IpAddr::from([10, 0, 0, last])
}

#[test]
fn one_sandbox_is_held_to_its_limit_and_another_is_not_affected() {
    let route = limited_route("{ client_per_minute = 2 }");
    let mut usage = Usage::default();
    let now = Instant::now();
    assert!(usage.take(&route, sandbox(1), now).is_ok());
    assert!(usage.take(&route, sandbox(1), now).is_ok());
    assert_eq!(
        usage.take(&route, sandbox(1), now),
        Err("this sandbox's requests per minute")
    );
    assert!(usage.take(&route, sandbox(2), now).is_ok());
    assert!(usage.take(&route, sandbox(1), now + MINUTE).is_ok());
}

#[test]
fn the_hour_limit_outlasts_the_minute() {
    let route = limited_route("{ client_per_minute = 2, client_per_hour = 3 }");
    let mut usage = Usage::default();
    let now = Instant::now();
    assert!(usage.take(&route, sandbox(1), now).is_ok());
    assert!(usage.take(&route, sandbox(1), now).is_ok());
    assert!(usage.take(&route, sandbox(1), now + MINUTE).is_ok());
    assert_eq!(
        usage.take(&route, sandbox(1), now + MINUTE),
        Err("this sandbox's requests per hour")
    );
    assert!(usage.take(&route, sandbox(1), now + HOUR).is_ok());
}

#[test]
fn all_sandboxes_together_share_the_day() {
    let route = limited_route("{ all_per_day = 2 }");
    let mut usage = Usage::default();
    let now = Instant::now();
    assert!(usage.take(&route, sandbox(1), now).is_ok());
    assert!(usage.take(&route, sandbox(2), now).is_ok());
    assert_eq!(
        usage.take(&route, sandbox(3), now),
        Err("all sandboxes' requests per day")
    );
    assert!(usage.take(&route, sandbox(3), now + DAY).is_ok());
}

#[tokio::test]
async fn a_request_over_the_limit_is_refused_before_the_upstream_sees_it() {
    let upstream = serve(axum::Router::new().fallback(upstream)).await;
    let config: Config = toml::from_str(&format!(
        r#"
        listen = "127.0.0.1:0"
        [[route]]
        name = "llm"
        prefix = "/llm"
        upstream = "http://{upstream}"
        allow = [{{ methods = ["POST"], path_prefix = "/v1/messages" }}]
        limit = {{ client_per_minute = 1 }}
        "#
    ))
    .unwrap();
    let router = format!(
        "http://{}",
        serve(app(super::router(config).unwrap(), Audience::Sandbox)).await
    );
    let client = reqwest::Client::new();
    let send = |path: &'static str| client.post(format!("{router}/llm{path}")).send();
    assert_eq!(send("/v1/messages").await.unwrap().status(), 200);
    // A request the rules refuse does not use up the limit.
    assert_eq!(send("/v1/other").await.unwrap().status(), 403);
    let limited = send("/v1/messages").await.unwrap();
    assert_eq!(limited.status(), 429);
    assert!(limited
        .text()
        .await
        .unwrap()
        .contains("requests per minute"));
}

#[tokio::test]
async fn a_router_given_its_key_again_is_still_trusted_after_a_restart() {
    let key = rcgen::KeyPair::generate().unwrap().serialize_pem();
    let key_file = secret_file("authority-key", &key);
    // What a sandbox fetched from the router that ran before.
    let before = Authority::new(Some(&key)).unwrap();
    let fetched = reqwest::Certificate::from_pem(before.pem.as_bytes()).unwrap();

    let upstream = serve(axum::Router::new().fallback(upstream)).await;
    let config: Config = toml::from_str(&format!(
        r#"
        listen = "127.0.0.1:0"
        authority_key = "{}"
        [[route]]
        name = "example"
        host = "example.test"
        upstream = "http://{upstream}"
        allow = [{{ methods = ["GET"], path_prefix = "/" }}]
        "#,
        key_file.display()
    ))
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(super::proxy::serve(
        listener,
        super::router(config).unwrap(),
        Audience::Sandbox,
    ));

    let response = sandboxed_client(&proxy, fetched)
        .get("https://example.test/")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
}

#[tokio::test]
async fn a_router_without_its_key_is_not_trusted_after_a_restart() {
    let secret = secret_file("proxy-restart", "real-secret");
    let (_, before) = proxy(&secret).await;
    let (proxy, _) = proxy(&secret).await;
    let result = sandboxed_client(&proxy, before)
        .get("https://example.test/")
        .send()
        .await;
    assert!(result.is_err());
}

/// A router where sandboxes may read from `example.test` and the parent may also push
/// to one repository there, with a credential only the parent's route adds.
async fn two_audiences(secret: &Path) -> (String, String, reqwest::Certificate) {
    let upstream = serve(axum::Router::new().fallback(upstream)).await;
    let config: Config = toml::from_str(&format!(
        r#"
        listen = "127.0.0.1:0"
        [[route]]
        name = "read"
        host = "example.test"
        upstream = "http://{upstream}"
        allow = [{{ methods = ["GET"], path_prefix = "/" }}]

        [[route]]
        name = "push"
        for = "parent"
        host = "example.test"
        upstream = "http://{upstream}"
        allow = [
            {{ methods = ["GET"], path_prefix = "/org/repo.git/info/refs" }},
            {{ methods = ["POST"], path_prefix = "/org/repo.git/git-receive-pack" }},
        ]
        inject = [{{ header = "authorization", basic_user = "x-access-token", file = "{}" }}]
        "#,
        secret.display()
    ))
    .unwrap();
    let router = super::router(config).unwrap();
    let authority = reqwest::Certificate::from_pem(router.authority.pem.as_bytes()).unwrap();
    let mut proxies = Vec::new();
    for audience in [Audience::Sandbox, Audience::Parent] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        proxies.push(format!("http://{}", listener.local_addr().unwrap()));
        tokio::spawn(super::proxy::serve(listener, router.clone(), audience));
    }
    (proxies.remove(0), proxies.remove(0), authority)
}

#[tokio::test]
async fn the_parent_may_push_where_a_sandbox_may_not() {
    let secret = secret_file("push", "real-token");
    let (for_sandboxes, for_parent, authority) = two_audiences(&secret).await;
    let push = "https://example.test/org/repo.git/git-receive-pack";

    let sandbox = sandboxed_client(&for_sandboxes, authority.clone());
    assert_eq!(sandbox.post(push).send().await.unwrap().status(), 403);
    let read: serde_json::Value = sandbox
        .get("https://example.test/org/repo.git/info/refs")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    // The sandbox's route adds no credential, though the parent's route to the same
    // host does.
    assert!(read["headers"].get("authorization").is_none());

    let parent = sandboxed_client(&for_parent, authority);
    let pushed: serde_json::Value = parent
        .post(push)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    // "x-access-token:real-token", as git over HTTPS sends a token.
    assert_eq!(
        pushed["headers"]["authorization"],
        "Basic eC1hY2Nlc3MtdG9rZW46cmVhbC10b2tlbg=="
    );
    // The parent's route names one repository, and the sandboxes' routes are not the
    // parent's either.
    let other = "https://example.test/org/other.git/git-receive-pack";
    assert_eq!(parent.post(other).send().await.unwrap().status(), 403);
    let elsewhere = "https://example.test/anything";
    assert_eq!(parent.get(elsewhere).send().await.unwrap().status(), 403);
}

/// A stand-in for GitHub's API for apps: says where the app is installed and hands out
/// tokens, counting them, and records what was asked.
#[derive(Clone, Default)]
struct FakeGithub {
    tokens: Arc<Mutex<Vec<serde_json::Value>>>,
}

async fn fake_github(State(github): State<FakeGithub>, request: Request) -> Response {
    let signed = request
        .headers()
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("Bearer ") && value.matches('.').count() == 2);
    let path = request.uri().path().to_string();
    let body = axum::body::to_bytes(request.into_body(), 4096)
        .await
        .unwrap();
    let answer = match path.as_str() {
        _ if !signed => return Response::builder().status(401).body(Body::empty()).unwrap(),
        "/repos/org/repo/installation" => serde_json::json!({"id": 7}),
        "/app/installations/7/access_tokens" => {
            let mut tokens = github.tokens.lock().unwrap();
            tokens.push(serde_json::from_slice(&body).unwrap());
            serde_json::json!({"token": format!("app-token-{}", tokens.len())})
        }
        _ => return Response::builder().status(404).body(Body::empty()).unwrap(),
    };
    Response::builder()
        .header("content-type", "application/json")
        .body(Body::from(answer.to_string()))
        .unwrap()
}

/// A private key as GitHub hands one out (`traditional`), or as newer tools write it.
fn rsa_key(name: &str, traditional: bool) -> std::path::PathBuf {
    let path = secret_file(name, "");
    let mut command = std::process::Command::new("openssl");
    command.args(["genrsa", "-out"]).arg(&path);
    if traditional {
        command.arg("-traditional");
    }
    assert!(command.arg("2048").output().unwrap().status.success());
    path
}

async fn router_as_app(key: &Path, github: FakeGithub) -> String {
    let upstream = serve(axum::Router::new().fallback(upstream)).await;
    let api = serve(axum::Router::new().fallback(fake_github).with_state(github)).await;
    let config: Config = toml::from_str(&format!(
        r#"
        listen = "127.0.0.1:0"
        [[route]]
        name = "push"
        prefix = "/git"
        upstream = "http://{upstream}"
        allow = [{{ methods = ["POST"], path_prefix = "/org/repo.git/git-receive-pack" }}]
        inject = [{{ header = "authorization", basic_user = "x-access-token", github_app = {{ id = "42", key_file = "{}", repository = "org/repo", api = "http://{api}" }} }}]
        "#,
        key.display()
    ))
    .unwrap();
    let address = serve(app(super::router(config).unwrap(), Audience::Sandbox)).await;
    format!("http://{address}")
}

#[tokio::test]
async fn pushes_with_a_token_got_as_a_github_app_and_keeps_it() {
    for (name, traditional) in [("app-old", true), ("app-new", false)] {
        let github = FakeGithub::default();
        let router = router_as_app(&rsa_key(name, traditional), github.clone()).await;
        for _ in 0..2 {
            let seen: serde_json::Value = client()
                .post(format!("{router}/git/org/repo.git/git-receive-pack"))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            // "x-access-token:app-token-1": the second push uses the token of the first.
            assert_eq!(
                seen["headers"]["authorization"],
                "Basic eC1hY2Nlc3MtdG9rZW46YXBwLXRva2VuLTE="
            );
        }
        let asked = github.tokens.lock().unwrap();
        assert_eq!(asked.len(), 1);
        // The token is asked for this repository alone, and for its contents only.
        assert_eq!(asked[0]["repositories"], serde_json::json!(["repo"]));
        assert_eq!(
            asked[0]["permissions"],
            serde_json::json!({"contents": "write"})
        );
    }
}

#[tokio::test]
async fn sends_nothing_upstream_when_the_app_key_is_no_key() {
    let key = secret_file("app-bad", "not a key");
    let github = FakeGithub::default();
    let router = router_as_app(&key, github.clone()).await;
    let response = client()
        .post(format!("{router}/git/org/repo.git/git-receive-pack"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 502);
    assert!(github.tokens.lock().unwrap().is_empty());
}

/// A push request as git writes it: each ref update as a line with its length in front,
/// the first one with capabilities, then `0000` and the objects.
fn push_body(updates: &[(&str, &str, &str)]) -> Vec<u8> {
    let mut body = Vec::new();
    for (index, (old, new, name)) in updates.iter().enumerate() {
        let capabilities = if index == 0 {
            "\0report-status side-band-64k"
        } else {
            ""
        };
        let line = format!("{old} {new} {name}{capabilities}\n");
        body.extend_from_slice(format!("{:04x}{line}", line.len() + 4).as_bytes());
    }
    body.extend_from_slice(b"0000PACK-and-then-the-objects");
    body
}

const NONE: &str = "0000000000000000000000000000000000000000";
const ONE: &str = "1111111111111111111111111111111111111111";
const TWO: &str = "2222222222222222222222222222222222222222";

#[test]
fn reads_what_a_push_asks_for() {
    let body = push_body(&[
        (NONE, ONE, "refs/heads/work-a"),
        (ONE, TWO, "refs/heads/main"),
    ]);
    let updates = ref_updates(&body).unwrap().unwrap();
    assert_eq!(updates.len(), 2);
    assert_eq!(updates[0].name, "refs/heads/work-a");
    assert_eq!(updates[1].old, ONE);
    // Cut short, it is not judged yet; what is no push at all is refused.
    assert_eq!(ref_updates(&body[..30]).unwrap(), None);
    assert!(ref_updates(b"PACK....").is_err());
    assert!(ref_updates(b"0009hello0000").is_err());
    // What git sends first to a server that may want a login: nothing to do.
    assert_eq!(ref_updates(b"0000").unwrap(), Some(Vec::new()));
}

async fn router_for_new_branches() -> String {
    let upstream = serve(axum::Router::new().fallback(upstream)).await;
    let config: Config = toml::from_str(&format!(
        r#"
        listen = "127.0.0.1:0"
        [[route]]
        name = "push"
        prefix = "/git"
        upstream = "http://{upstream}"
        allow = [{{ methods = ["POST"], path_prefix = "/org/repo.git/git-receive-pack", push = {{ new_branches = "work-" }} }}]
        "#
    ))
    .unwrap();
    let address = serve(app(super::router(config).unwrap(), Audience::Sandbox)).await;
    format!("http://{address}/git/org/repo.git/git-receive-pack")
}

#[tokio::test]
async fn a_push_may_only_make_new_branches_of_the_agreed_name() {
    let push = router_for_new_branches().await;
    let send = |body: Vec<u8>| client().post(&push).body(body).send();

    let new_branch = push_body(&[(NONE, ONE, "refs/heads/work-a")]);
    let sent = new_branch.len();
    let seen: serde_json::Value = send(new_branch).await.unwrap().json().await.unwrap();
    // All of it arrives upstream, the part the router read first included.
    assert_eq!(seen["body_bytes"], sent);

    for refused in [
        push_body(&[(ONE, TWO, "refs/heads/work-a")]),
        push_body(&[(ONE, NONE, "refs/heads/work-a")]),
        push_body(&[(NONE, ONE, "refs/heads/main")]),
        push_body(&[(NONE, ONE, "refs/tags/work-a")]),
        push_body(&[
            (NONE, ONE, "refs/heads/work-a"),
            (ONE, TWO, "refs/heads/main"),
        ]),
        b"not a push".to_vec(),
        b"00".to_vec(),
    ] {
        assert_eq!(send(refused).await.unwrap().status(), 403);
    }
    assert_eq!(send(b"0000".to_vec()).await.unwrap().status(), 200);
}

#[tokio::test]
async fn routes_that_share_a_host_each_take_what_their_rules_allow() {
    let upstream = serve(axum::Router::new().fallback(upstream)).await;
    let (first, second) = (
        secret_file("first", "for-one"),
        secret_file("second", "for-two"),
    );
    let route = |name: &str, secret: &Path| {
        format!(
            r#"
            [[route]]
            name = "{name}"
            host = "example.test"
            upstream = "http://{upstream}"
            allow = [{{ methods = ["GET"], path_prefix = "/org/{name}.git" }}]
            inject = [{{ header = "authorization", value_prefix = "Bearer ", file = "{}" }}]
            "#,
            secret.display()
        )
    };
    let config: Config = toml::from_str(&format!(
        "listen = \"127.0.0.1:0\"\n{}{}",
        route("one", &first),
        route("two", &second)
    ))
    .unwrap();
    let router = super::router(config).unwrap();
    let authority = reqwest::Certificate::from_pem(router.authority.pem.as_bytes()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(super::proxy::serve(listener, router, Audience::Sandbox));
    let client = sandboxed_client(&proxy, authority);

    for (repository, secret) in [("one", "Bearer for-one"), ("two", "Bearer for-two")] {
        let seen: serde_json::Value = client
            .get(format!(
                "https://example.test/org/{repository}.git/info/refs"
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(seen["headers"]["authorization"], secret);
    }
    let other = client.get("https://example.test/org/three.git/info/refs");
    assert_eq!(other.send().await.unwrap().status(), 403);
}

#[test]
fn an_escaped_character_is_plain_unless_it_could_change_where_the_path_leads() {
    assert!(is_plain("/github.com/%21masterminds/goutils/@v/v1.1.1.mod"));
    for path in [
        "/a/%2e%2e/b",
        "/a%2Fb",
        "/a%5cb",
        "/a%252e",
        "/a%0ab",
        "/a%",
        "/a%2",
        "/a%zz",
        "/a%e2",
    ] {
        assert!(!is_plain(path), "{path}");
    }
}

#[test]
fn the_log_names_what_a_jsonrpc_request_calls_and_nothing_of_its_arguments() {
    let call = br#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"list_tasks","arguments":{"query":"private words"}}}"#;
    assert_eq!(jsonrpc_calls(call), "tools/call list_tasks");
    assert_eq!(
        jsonrpc_calls(br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#),
        "tools/list"
    );
    assert_eq!(
        jsonrpc_calls(
            br#"[{"method":"initialize"},{"method":"tools/call","params":{"name":"a"}}]"#
        ),
        "initialize, tools/call a"
    );
    assert_eq!(
        jsonrpc_calls(br#"{"jsonrpc":"2.0","id":1,"result":{}}"#),
        "answer"
    );
    assert_eq!(jsonrpc_calls(b"private words"), "not JSON");
}

#[tokio::test]
async fn a_request_read_for_the_log_arrives_upstream_whole() {
    let upstream = serve(axum::Router::new().fallback(upstream)).await;
    let config: Config = toml::from_str(&format!(
        r#"
        listen = "127.0.0.1:0"
        [[route]]
        name = "tools"
        prefix = "/tools"
        upstream = "http://{upstream}/mcp"
        allow = [{{ methods = ["POST"], path_prefix = "/" }}]
        log_jsonrpc_calls = true
        "#
    ))
    .unwrap();
    let address = serve(app(super::router(config).unwrap(), Audience::Sandbox)).await;
    let body = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_tasks"}}"#;
    let seen: serde_json::Value = client()
        .post(format!("http://{address}/tools"))
        .body(body.to_vec())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(seen["body_bytes"], body.len());
    assert_eq!(seen["path"], "/mcp");
}

/// A cluster that says the pod at every address is `name` in the namespace `work`, with
/// the given label.
async fn fake_cluster(tier: &'static str) -> SocketAddr {
    serve(
        axum::Router::new().fallback(move |request: Request| async move {
            assert_eq!(request.uri().path(), "/api/v1/pods");
            let address = request
                .uri()
                .query()
                .unwrap()
                .rsplit("%3D")
                .next()
                .unwrap()
                .to_string();
            Response::new(Body::from(
                serde_json::json!({"items": [{
                    "metadata": {"namespace": "work", "name": "runner-1", "labels": {"tier": tier}},
                    "spec": {"serviceAccountName": "runner"},
                    "status": {"phase": "Running", "podIP": address},
                }]})
                .to_string(),
            ))
        }),
    )
    .await
}

async fn router_with_callers(cluster: SocketAddr, secret: &Path) -> String {
    let upstream = serve(axum::Router::new().fallback(upstream)).await;
    let config: Config = toml::from_str(&format!(
        r#"
        listen = "127.0.0.1:0"
        [cluster]
        api = {{ url = "http://{cluster}" }}
        [[route]]
        name = "paid"
        prefix = "/paid"
        upstream = "http://{upstream}"
        callers = [{{ namespace = "work", labels = {{ tier = "paid" }} }}]
        allow = [{{ path_prefix = "/" }}]
        inject = [{{ header = "authorization", value_prefix = "Bearer ", file = "{}" }}]
        [[route]]
        name = "open"
        prefix = "/open"
        upstream = "http://{upstream}"
        allow = [{{ path_prefix = "/" }}]
        "#,
        secret.display()
    ))
    .unwrap();
    format!(
        "http://{}",
        serve(app(super::router(config).unwrap(), Audience::Sandbox)).await
    )
}

#[tokio::test]
async fn a_route_with_callers_is_only_for_the_pods_it_describes() {
    let secret = secret_file("callers", "real-secret");
    let paid = router_with_callers(fake_cluster("paid").await, &secret).await;
    let seen: serde_json::Value = client()
        .get(format!("{paid}/paid/thing"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(seen["headers"]["authorization"], "Bearer real-secret");

    let free = router_with_callers(fake_cluster("free").await, &secret).await;
    let refused = client()
        .get(format!("{free}/paid/thing"))
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    let open = client()
        .get(format!("{free}/open/thing"))
        .send()
        .await
        .unwrap();
    assert_eq!(open.status(), StatusCode::OK);
}

#[test]
fn callers_need_a_cluster_to_ask_and_a_cluster_route_needs_callers() {
    let config = |text: &str| toml::from_str::<Config>(text).unwrap().check();
    let no_cluster = config(
        r#"
        listen = "127.0.0.1:0"
        [[route]]
        name = "a"
        prefix = "/a"
        upstream = "http://127.0.0.1:1"
        callers = [{ namespace = "work" }]
        "#,
    );
    assert!(no_cluster.unwrap_err().contains("[cluster]"));
    let no_callers = config(
        r#"
        listen = "127.0.0.1:0"
        [cluster]
        [[route]]
        name = "a"
        for = "cluster"
        prefix = "/a"
        upstream = "http://127.0.0.1:1"
        "#,
    );
    assert!(no_callers.unwrap_err().contains("callers"));
}
