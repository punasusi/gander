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
async fn a_body_keeps_its_length_and_no_body_stays_none() {
    let secret = secret_file("length", "real-secret");
    let router = router(&secret).await;
    let with_body: serde_json::Value = client()
        .post(format!("{router}/llm/v1/messages"))
        .body("x=1")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(with_body["headers"]["content-length"], "3");
    assert_eq!(with_body["body_bytes"], 3);
    assert!(with_body["headers"].get("transfer-encoding").is_none());
    let without: serde_json::Value = client()
        .post(format!("{router}/llm/v1/messages"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(without["headers"].get("transfer-encoding").is_none());
    assert_eq!(without["body_bytes"], 0);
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
    router_for_pushes(r#"{ new_branches = "work-" }"#).await
}

async fn router_for_pushes(push: &str) -> String {
    let upstream = serve(axum::Router::new().fallback(upstream)).await;
    let config: Config = toml::from_str(&format!(
        r#"
        listen = "127.0.0.1:0"
        [[route]]
        name = "push"
        prefix = "/git"
        upstream = "http://{upstream}"
        allow = [{{ methods = ["POST"], path_prefix = "/org/repo.git/git-receive-pack", push = {push} }}]
        "#
    ))
    .unwrap();
    let address = serve(app(super::router(config).unwrap(), Audience::Sandbox)).await;
    format!("http://{address}/git/org/repo.git/git-receive-pack")
}

#[tokio::test]
async fn a_push_may_move_a_branch_of_the_agreed_name_where_the_rule_says_so() {
    let push = router_for_pushes(r#"{ new_branches = "work-", may_move = true }"#).await;
    let send = |body: Vec<u8>| client().post(&push).body(body).send();

    for allowed in [
        push_body(&[(NONE, ONE, "refs/heads/work-a")]),
        push_body(&[(ONE, TWO, "refs/heads/work-a")]),
    ] {
        assert_eq!(send(allowed).await.unwrap().status(), 200);
    }
    for refused in [
        push_body(&[(ONE, NONE, "refs/heads/work-a")]),
        push_body(&[(ONE, TWO, "refs/heads/main")]),
        push_body(&[(ONE, TWO, "refs/tags/work-a")]),
        push_body(&[
            (ONE, TWO, "refs/heads/work-a"),
            (ONE, TWO, "refs/heads/main"),
        ]),
    ] {
        assert_eq!(send(refused).await.unwrap().status(), 403);
    }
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

#[tokio::test]
async fn a_pod_the_cluster_lists_a_moment_late_is_still_its_caller() {
    let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = asked.clone();
    let cluster = serve(axum::Router::new().fallback(move || {
        let count = count.clone();
        async move {
            let items = if count.fetch_add(1, std::sync::atomic::Ordering::SeqCst) < 2 {
                serde_json::json!([])
            } else {
                serde_json::json!([{
                    "metadata": {"namespace": "work", "name": "runner-1", "labels": {"tier": "paid"}},
                    "spec": {"serviceAccountName": "runner"},
                    "status": {"phase": "Running", "podIP": "127.0.0.1"},
                }])
            };
            Response::new(Body::from(serde_json::json!({ "items": items }).to_string()))
        }
    }))
    .await;
    let secret = secret_file("late", "real-secret");
    let paid = router_with_callers(cluster, &secret).await;
    let answered = client()
        .get(format!("{paid}/paid/thing"))
        .send()
        .await
        .unwrap();
    assert_eq!(answered.status(), StatusCode::OK);
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 3);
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

/// A router whose one route, `/svc`, is written out by the caller; `{upstream}` in it
/// stands for a local upstream that reports what reached it.
async fn router_with_route(route: &str) -> String {
    let upstream = serve(axum::Router::new().fallback(upstream)).await;
    let config: Config = toml::from_str(&format!(
        "listen = \"127.0.0.1:0\"\n[[route]]\nname = \"svc\"\nprefix = \"/svc\"\n\
         upstream = \"http://{upstream}\"\nallow = [{{ path_prefix = \"/\" }}]\n{route}"
    ))
    .unwrap();
    format!(
        "http://{}",
        serve(app(super::router(config).unwrap(), Audience::Sandbox)).await
    )
}

#[tokio::test]
async fn a_placeholder_is_swapped_wherever_the_caller_wrote_it() {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    let secret = secret_file("placeholder", "s3cr3t/+value\n");
    let router = router_with_route(&format!(
        r#"inject = [{{ placeholder = "PLACEHOLDER_TOKEN", file = "{}" }}]"#,
        secret.display()
    ))
    .await;
    let seen: serde_json::Value = client()
        .get(format!("{router}/svc/thing?key=PLACEHOLDER_TOKEN&other=1"))
        .header("authorization", "Bearer PLACEHOLDER_TOKEN")
        .header("private-token", "PLACEHOLDER_TOKEN")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(seen["headers"]["authorization"], "Bearer s3cr3t/+value");
    assert_eq!(seen["headers"]["private-token"], "s3cr3t/+value");
    assert_eq!(seen["query"], "key=s3cr3t%2F%2Bvalue&other=1");

    let basic = STANDARD.encode("someone@example.test:PLACEHOLDER_TOKEN");
    let seen: serde_json::Value = client()
        .get(format!("{router}/svc/thing"))
        .header("authorization", format!("Basic {basic}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        seen["headers"]["authorization"],
        format!(
            "Basic {}",
            STANDARD.encode("someone@example.test:s3cr3t/+value")
        )
    );

    // A credential that is not the placeholder is the caller's own, and is dropped.
    let seen: serde_json::Value = client()
        .get(format!("{router}/svc/thing"))
        .header("authorization", "Bearer something-else")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(seen["headers"].get("authorization").is_none());
}

/// An upstream that hands back the body it was sent.
async fn echo(request: Request) -> Response {
    let body = axum::body::to_bytes(request.into_body(), 4 << 20)
        .await
        .unwrap();
    Response::new(Body::from(body))
}

#[tokio::test]
async fn a_placeholder_in_a_body_is_swapped_only_where_that_is_asked_for() {
    let secret = secret_file("in-body", "quote\"and&amp");
    let upstream = serve(axum::Router::new().fallback(echo)).await;
    let route = |in_body: bool| {
        let config: Config = toml::from_str(&format!(
            r#"
            listen = "127.0.0.1:0"
            [[route]]
            name = "svc"
            prefix = "/svc"
            upstream = "http://{upstream}"
            allow = [{{ path_prefix = "/" }}]
            inject = [{{ placeholder = "PLACEHOLDER_TOKEN", file = "{}", in_body = {in_body} }}]
            "#,
            secret.display()
        ))
        .unwrap();
        async move {
            format!(
                "http://{}",
                serve(app(super::router(config).unwrap(), Audience::Sandbox)).await
            )
        }
    };
    let send = |router: String, kind: &'static str, body: &'static str| async move {
        client()
            .post(format!("{router}/svc/x"))
            .header("content-type", kind)
            .body(body)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap()
    };
    let swapping = route(true).await;
    assert_eq!(
        send(
            swapping.clone(),
            "application/json",
            r#"{"token":"PLACEHOLDER_TOKEN"}"#
        )
        .await,
        r#"{"token":"quote\"and&amp"}"#
    );
    assert_eq!(
        send(
            swapping,
            "application/x-www-form-urlencoded",
            "token=PLACEHOLDER_TOKEN&a=1"
        )
        .await,
        "token=quote%22and%26amp&a=1"
    );
    let not_swapping = route(false).await;
    assert_eq!(
        send(
            not_swapping,
            "application/json",
            r#"{"token":"PLACEHOLDER_TOKEN"}"#
        )
        .await,
        r#"{"token":"PLACEHOLDER_TOKEN"}"#
    );
}

#[tokio::test]
async fn a_secret_can_go_in_the_query() {
    let secret = secret_file("query", "k e y");
    let router = router_with_route(&format!(
        r#"inject = [{{ query = "api_key", file = "{}" }}]"#,
        secret.display()
    ))
    .await;
    let seen: serde_json::Value = client()
        .get(format!("{router}/svc/thing?a=1"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(seen["query"], "a=1&api_key=k%20e%20y");
}

/// A token endpoint that counts how often it is asked, wants the newest refresh token,
/// and hands out a new one each time.
async fn fake_oauth(State(asked): State<Arc<Mutex<Vec<String>>>>, request: Request) -> Response {
    let body = axum::body::to_bytes(request.into_body(), 1 << 20)
        .await
        .unwrap();
    let form = String::from_utf8(body.to_vec()).unwrap();
    let mut asked = asked.lock().unwrap();
    asked.push(form);
    let count = asked.len();
    Response::builder()
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "access_token": format!("access-{count}"),
                "expires_in": 3600,
                "refresh_token": format!("refresh-{count}"),
            })
            .to_string(),
        ))
        .unwrap()
}

#[tokio::test]
async fn gets_a_token_as_an_oauth_client_and_keeps_it() {
    let asked = Arc::new(Mutex::new(Vec::new()));
    let endpoint = serve(
        axum::Router::new()
            .fallback(fake_oauth)
            .with_state(asked.clone()),
    )
    .await;
    let client_secret = secret_file("oauth-client", "client-secret");
    let refresh = secret_file("oauth-refresh", "refresh-0");
    let router = router_with_route(&format!(
        r#"inject = [{{ header = "authorization", value_prefix = "Bearer ", oauth = {{ token_url = "http://{endpoint}/token", client_id = "me", client_secret_file = "{}", refresh_token_file = "{}", scope = "read" }} }}]"#,
        client_secret.display(),
        refresh.display()
    ))
    .await;
    let authorization = || async {
        let seen: serde_json::Value = client()
            .get(format!("{router}/svc/thing"))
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
    assert_eq!(authorization().await, "Bearer access-1");
    assert_eq!(authorization().await, "Bearer access-1");
    let asked = asked.lock().unwrap();
    assert_eq!(asked.len(), 1);
    for part in [
        "grant_type=refresh_token",
        "refresh_token=refresh-0",
        "client_id=me",
        "client_secret=client-secret",
        "scope=read",
    ] {
        assert!(asked[0].contains(part), "{part} in {}", asked[0]);
    }
}

#[tokio::test]
async fn a_replaced_refresh_token_is_written_to_the_secret_it_came_from() {
    let asked = Arc::new(Mutex::new(Vec::new()));
    let endpoint = serve(
        axum::Router::new()
            .fallback(fake_oauth)
            .with_state(asked.clone()),
    )
    .await;
    let written = Arc::new(Mutex::new(Vec::new()));
    let seen = written.clone();
    let cluster = serve(axum::Router::new().fallback(move |request: Request| {
        let seen = seen.clone();
        async move {
            let line = format!(
                "{} {} {}",
                request.method(),
                request.uri().path(),
                request.headers()["authorization"].to_str().unwrap()
            );
            let body = axum::body::to_bytes(request.into_body(), 1 << 20)
                .await
                .unwrap();
            seen.lock()
                .unwrap()
                .push(format!("{line} {}", String::from_utf8_lossy(&body)));
            Response::new(Body::from("{}"))
        }
    }))
    .await;
    let refresh = secret_file("oauth-kept", "refresh-0");
    let account = secret_file("oauth-kept-account", "account-token");
    let config: Config = toml::from_str(&format!(
        "listen = \"127.0.0.1:0\"\n[cluster]\napi = {{ url = \"http://{cluster}\", token_file = \"{}\" }}",
        account.display()
    ))
    .unwrap();
    let router = super::router(config).unwrap();
    let oauth: Oauth = toml::from_str(&format!(
        "token_url = \"http://{endpoint}/token\"\nclient_id = \"me\"\nrefresh_token_file = \"{}\"\nkeep_in = {{ namespace = \"routing\", secret = \"held\", key = \"refresh\" }}",
        refresh.display()
    ))
    .unwrap();
    router.oauth_token("key", &oauth).await.unwrap();
    let written = written.lock().unwrap();
    assert_eq!(
        written[0],
        r#"PATCH /api/v1/namespaces/routing/secrets/held Bearer account-token {"stringData":{"refresh":"refresh-1"}}"#
    );
}

#[tokio::test]
async fn a_token_endpoint_that_refuses_in_its_answer_gives_no_token() {
    let endpoint = serve(axum::Router::new().fallback(|| async {
        Response::new(Body::from(
            r#"{"ok":false,"error":"invalid_refresh_token"}"#,
        ))
    }))
    .await;
    let refresh = secret_file("oauth-refused", "refresh-0");
    let config: Config = toml::from_str("listen = \"127.0.0.1:0\"").unwrap();
    let router = super::router(config).unwrap();
    let oauth: Oauth = toml::from_str(&format!(
        "token_url = \"http://{endpoint}/token\"\nclient_id = \"me\"\nrefresh_token_file = \"{}\"",
        refresh.display()
    ))
    .unwrap();
    let refused = router.oauth_token("key", &oauth).await.unwrap_err();
    assert!(refused.contains("invalid_refresh_token"));
}

#[tokio::test]
async fn the_newest_refresh_token_is_used_until_the_file_changes() {
    let asked = Arc::new(Mutex::new(Vec::new()));
    let endpoint = serve(
        axum::Router::new()
            .fallback(fake_oauth)
            .with_state(asked.clone()),
    )
    .await;
    let refresh = secret_file("oauth-rotating", "refresh-0");
    let config: Config = toml::from_str("listen = \"127.0.0.1:0\"").unwrap();
    let router = super::router(config).unwrap();
    let oauth: Oauth = toml::from_str(&format!(
        "token_url = \"http://{endpoint}/token\"\nclient_id = \"me\"\nrefresh_token_file = \"{}\"",
        refresh.display()
    ))
    .unwrap();
    router.oauth_token("key", &oauth).await.unwrap();
    router.oauth_token("key", &oauth).await.unwrap();
    std::fs::write(&refresh, "refresh-new").unwrap();
    router.oauth_token("key", &oauth).await.unwrap();
    let asked = asked.lock().unwrap();
    assert!(asked[0].contains("refresh_token=refresh-0"));
    assert!(asked[1].contains("refresh_token=refresh-1"));
    assert!(asked[2].contains("refresh_token=refresh-new"));
}

#[tokio::test]
async fn routes_are_also_read_from_a_folder_of_files() {
    let folder = std::env::temp_dir().join(format!("goose-router-routes-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(
        folder.join("one.toml"),
        "[[route]]\nname = \"one\"\nprefix = \"/one\"\nupstream = \"http://127.0.0.1:1\"\n",
    )
    .unwrap();
    std::fs::write(folder.join("ignored.txt"), "not routes").unwrap();
    let config: Config = toml::from_str(&format!(
        "listen = \"127.0.0.1:0\"\nroutes_dir = \"{}\"",
        folder.display()
    ))
    .unwrap();
    let router = super::router(config).unwrap();
    let names: Vec<&str> = router
        .config
        .routes
        .iter()
        .map(|route| route.name.as_str())
        .collect();
    assert_eq!(names, ["one"]);
}

#[tokio::test]
async fn a_request_is_signed_again_with_the_real_keys() {
    let access = secret_file("aws-access", "REALACCESS");
    let secret = secret_file("aws-secret", "realsecret");
    let router = router_with_route(&format!(
        r#"aws = {{ access_key_file = "{}", secret_key_file = "{}", region = "us-east-1", service = "s3" }}"#,
        access.display(),
        secret.display()
    ))
    .await;
    let seen: serde_json::Value = client()
        .get(format!("{router}/svc/bucket/key?list-type=2"))
        .header("authorization", "AWS4-HMAC-SHA256 Credential=DUMMY/20200101/x/s3/aws4_request, SignedHeaders=host, Signature=00")
        .header("x-amz-date", "20200101T000000Z")
        .header("x-amz-meta-note", "kept")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let authorization = seen["headers"]["authorization"].as_str().unwrap();
    assert!(authorization.starts_with("AWS4-HMAC-SHA256 Credential=REALACCESS/"));
    assert!(authorization
        .contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-meta-note,"));
    assert_ne!(seen["headers"]["x-amz-date"], "20200101T000000Z");
    assert_eq!(seen["headers"]["x-amz-content-sha256"], "UNSIGNED-PAYLOAD");
}

#[test]
fn a_tunnel_and_an_inject_must_each_be_written_whole() {
    let check = |route: &str| {
        toml::from_str::<Config>(&format!(
            "listen = \"127.0.0.1:0\"\n[cluster]\n[[route]]\nname = \"r\"\n{route}"
        ))
        .unwrap()
        .check()
    };
    let caller = r#"callers = [{ namespace = "work" }]"#;
    assert!(check(&format!("host = \"*\"\ntunnel = true\n{caller}")).is_ok());
    assert!(check("host = \"*\"\ntunnel = true").is_err());
    assert!(check(&format!("host = \"*\"\n{caller}")).is_err());
    assert!(check(&format!("host = \"example.test\"\ntunnel = true\n{caller}")).is_err());
    let inject = |inject: &str| {
        check(&format!(
            "host = \"example.test\"\ninject = [{{ {inject} }}]"
        ))
    };
    assert!(inject(r#"placeholder = "PLACEHOLDER_X", env = "X""#).is_ok());
    assert!(inject(r#"placeholder = "short", env = "X""#).is_err());
    assert!(inject(r#"header = "a", query = "b", env = "X""#).is_err());
    assert!(inject(r#"env = "X""#).is_err());
    assert!(inject(r#"header = "a", env = "X", in_body = true"#).is_err());
}

#[tokio::test]
async fn a_tunnel_leads_out_only_and_only_for_its_callers() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let proxy_for = |tier: &'static str| async move {
        let cluster = fake_cluster(tier).await;
        let config: Config = toml::from_str(&format!(
            r#"
            listen = "127.0.0.1:0"
            [cluster]
            api = {{ url = "http://{cluster}" }}
            [[route]]
            name = "out"
            host = "*"
            tunnel = true
            callers = [{{ namespace = "work", labels = {{ tier = "open" }} }}]
            "#
        ))
        .unwrap();
        let router = super::router(config).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(super::proxy::serve(listener, router, Audience::Sandbox));
        address
    };
    let answer = |proxy: SocketAddr| async move {
        let mut stream = tokio::net::TcpStream::connect(proxy).await.unwrap();
        stream
            .write_all(b"CONNECT localhost:443 HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let mut head = [0u8; 12];
        stream.read_exact(&mut head).await.unwrap();
        String::from_utf8_lossy(&head).into_owned()
    };
    // The caller is let through, but this machine is not out on the internet.
    assert_eq!(answer(proxy_for("open").await).await, "HTTP/1.1 502");
    assert_eq!(answer(proxy_for("closed").await).await, "HTTP/1.1 403");
}

/// A router whose `ssh` is a script: it turns the login `first` down, and for any other
/// prints the command it was given and ends with 3.
async fn router_with_ssh(name: &str) -> String {
    use std::os::unix::fs::PermissionsExt;
    let folder =
        std::env::temp_dir().join(format!("goose-router-ssh-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    let program = folder.join("ssh");
    std::fs::write(
        &program,
        "#!/bin/sh\nfor last; do :; done\ncase \"$*\" in *first@10.0.0.5*) \
         echo 'first@10.0.0.5: Permission denied (publickey).' >&2; exit 255;; esac\n\
         [ \"$last\" != wait ] || sleep 30\n\
         echo \"ran: $last\"; echo oops >&2; exit 3\n",
    )
    .unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    let cluster = serve(axum::Router::new().fallback(|request: Request| async move {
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
                "metadata": {"namespace": "work", "name": "runner-1",
                    "labels": {"goose/job": "look"},
                    "annotations": {"goose/ssh-hosts": "web=10.0.0.5,far=192.0.2.7"}},
                "spec": {"serviceAccountName": "runner"},
                "status": {"phase": "Running", "podIP": address},
            }]})
            .to_string(),
        ))
    }))
    .await;
    let config: Config = toml::from_str(&format!(
        r#"
        listen = "127.0.0.1:0"
        [cluster]
        api = {{ url = "http://{cluster}" }}
        [ssh]
        callers = [{{ namespace = "work", labels = {{ "goose/job" = "look" }} }}]
        key_file = "/keys/machines"
        logins = ["first", "second"]
        direct = ["10.0.0.0/16"]
        pins_file = "{folder}/pins"
        program = "{folder}/ssh"
        "#,
        folder = folder.display()
    ))
    .unwrap();
    format!(
        "http://{}",
        serve(app(super::router(config).unwrap(), Audience::Sandbox)).await
    )
}

#[tokio::test]
async fn a_command_runs_on_a_machine_the_pod_was_given_with_the_login_it_takes() {
    let router = router_with_ssh("runs").await;
    let answer = client()
        .post(format!("{router}/ssh/web"))
        .body("uptime -p")
        .send()
        .await
        .unwrap();
    assert_eq!(answer.status(), StatusCode::OK);
    assert_eq!(answer.headers()["x-fleet-ssh-exit"], "3");
    assert_eq!(answer.headers()["x-fleet-ssh-stdout"], "15");
    assert_eq!(answer.headers()["x-fleet-ssh-cut"], "0");
    assert_eq!(answer.text().await.unwrap(), "ran: uptime -p\noops\n");
}

#[tokio::test]
async fn a_machine_the_pod_was_not_given_or_outside_the_ranges_is_not_reached() {
    let router = router_with_ssh("refuses").await;
    for name in ["other", "far", ""] {
        let answer = client()
            .post(format!("{router}/ssh/{name}"))
            .body("uptime")
            .send()
            .await
            .unwrap();
        assert_eq!(
            answer.headers()["x-fleet-ssh-error"],
            "host not allowed",
            "{name}"
        );
    }
    let long = client()
        .post(format!("{router}/ssh/web?timeout=901"))
        .body("uptime")
        .send()
        .await
        .unwrap();
    assert_eq!(long.status(), StatusCode::BAD_REQUEST);
    let got = client()
        .get(format!("{router}/ssh/web"))
        .send()
        .await
        .unwrap();
    assert_eq!(got.status(), StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn a_command_that_takes_too_long_is_ended() {
    let router = router_with_ssh("ends").await;
    let answer = client()
        .post(format!("{router}/ssh/web?timeout=1"))
        .body("wait")
        .send()
        .await
        .unwrap();
    assert_eq!(answer.headers()["x-fleet-ssh-error"], "timed out after 1s");
}

#[tokio::test]
async fn ssh_is_not_for_a_pod_its_callers_do_not_describe() {
    let router = router_with_callers(fake_cluster("paid").await, &secret_file("nossh", "s")).await;
    let answer = client()
        .post(format!("{router}/ssh/web"))
        .body("uptime")
        .send()
        .await
        .unwrap();
    assert_eq!(answer.status(), StatusCode::FORBIDDEN);
}
