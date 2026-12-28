//! Egress router for sandboxed subagents.
//!
//! A sandbox can reach nothing but this process. Each route maps a path prefix to one
//! upstream; a request passes only if a rule of that route allows its method and path.
//! Credentials the sandbox sends are dropped and the configured ones are added, so the
//! sandbox never holds a real secret. Everything else is refused and logged.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::response::Response;
use futures_util::TryStreamExt;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    listen: SocketAddr,
    #[serde(default, rename = "route")]
    routes: Vec<Route>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Route {
    name: String,
    /// Requests under this path go to `upstream`, with the prefix removed.
    prefix: String,
    upstream: String,
    /// No rules means nothing is allowed.
    #[serde(default)]
    allow: Vec<Rule>,
    #[serde(default)]
    inject: Vec<Inject>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    /// Empty means any method.
    #[serde(default)]
    methods: Vec<String>,
    path_prefix: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inject {
    header: String,
    /// Put before the secret, such as "Bearer ".
    #[serde(default)]
    value_prefix: String,
    /// Read on every request, so a rotated secret is picked up without a restart.
    file: Option<String>,
    env: Option<String>,
}

/// Never forwarded from the sandbox: credentials it has no business choosing, and headers
/// that belong to one connection.
const DROPPED: &[&str] = &[
    "authorization",
    "x-api-key",
    "proxy-authorization",
    "cookie",
    "host",
    "content-length",
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

struct Router {
    config: Config,
    client: reqwest::Client,
}

enum Refusal {
    NoRoute,
    BadPath,
    NotAllowed(String),
    Secret(String),
    Upstream(String),
}

impl Refusal {
    fn status(&self) -> StatusCode {
        match self {
            Refusal::NoRoute | Refusal::NotAllowed(_) => StatusCode::FORBIDDEN,
            Refusal::BadPath => StatusCode::BAD_REQUEST,
            Refusal::Secret(_) | Refusal::Upstream(_) => StatusCode::BAD_GATEWAY,
        }
    }

    fn reason(&self) -> String {
        match self {
            Refusal::NoRoute => "no route for this path".into(),
            Refusal::BadPath => "path is not in plain form".into(),
            Refusal::NotAllowed(route) => format!("not allowed by route '{route}'"),
            Refusal::Secret(route) => format!("credential for route '{route}' is unavailable"),
            Refusal::Upstream(error) => format!("upstream failed: {error}"),
        }
    }
}

/// A path that could mean something else upstream than it does to the rules is refused.
fn is_plain(path: &str) -> bool {
    !path.contains("//")
        && !path.contains('%')
        && !path.contains('\\')
        && !path
            .split('/')
            .any(|segment| segment == "." || segment == "..")
}

fn under(path: &str, prefix: &str) -> bool {
    let prefix = prefix.trim_end_matches('/');
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

impl Route {
    fn allows(&self, method: &str, path: &str) -> bool {
        self.allow.iter().any(|rule| {
            (rule.methods.is_empty() || rule.methods.iter().any(|m| m.eq_ignore_ascii_case(method)))
                && under(path, &rule.path_prefix)
        })
    }
}

impl Inject {
    fn value(&self) -> Option<HeaderValue> {
        let secret = match (&self.file, &self.env) {
            (Some(file), _) => std::fs::read_to_string(file).ok()?,
            (None, Some(env)) => std::env::var(env).ok()?,
            (None, None) => return None,
        };
        let secret = secret.trim();
        if secret.is_empty() {
            return None;
        }
        let mut value = HeaderValue::from_str(&format!("{}{}", self.value_prefix, secret)).ok()?;
        value.set_sensitive(true);
        Some(value)
    }
}

impl Router {
    async fn forward(&self, request: Request) -> Result<(String, Response), Refusal> {
        let path = request.uri().path().to_string();
        if !is_plain(&path) {
            return Err(Refusal::BadPath);
        }
        let route = self
            .config
            .routes
            .iter()
            .find(|route| under(&path, &route.prefix))
            .ok_or(Refusal::NoRoute)?;
        let rest = &path[route.prefix.trim_end_matches('/').len()..];
        let rest = if rest.is_empty() { "/" } else { rest };
        if !route.allows(request.method().as_str(), rest) {
            return Err(Refusal::NotAllowed(route.name.clone()));
        }

        let mut url = format!("{}{}", route.upstream.trim_end_matches('/'), rest);
        if let Some(query) = request.uri().query() {
            url.push('?');
            url.push_str(query);
        }

        let injected: HashSet<HeaderName> = route
            .inject
            .iter()
            .filter_map(|inject| HeaderName::try_from(inject.header.as_str()).ok())
            .collect();
        let mut headers = reqwest::header::HeaderMap::new();
        for (name, value) in request.headers() {
            if !DROPPED.contains(&name.as_str()) && !injected.contains(name) {
                headers.append(name.clone(), value.clone());
            }
        }
        for inject in &route.inject {
            let name = HeaderName::try_from(inject.header.as_str())
                .map_err(|_| Refusal::Secret(route.name.clone()))?;
            let value = inject
                .value()
                .ok_or_else(|| Refusal::Secret(route.name.clone()))?;
            headers.insert(name, value);
        }

        let method = request.method().clone();
        let body = reqwest::Body::wrap_stream(request.into_body().into_data_stream());
        let upstream = self
            .client
            .request(method, url)
            .headers(headers)
            .body(body)
            .send()
            .await
            .map_err(|error| Refusal::Upstream(error.without_url().to_string()))?;

        let mut response = Response::builder().status(upstream.status());
        for (name, value) in upstream.headers() {
            // A cookie the upstream sets is a credential too, and stays out of the sandbox.
            if !DROPPED.contains(&name.as_str()) && name != "set-cookie" {
                response = response.header(name, value);
            }
        }
        let body = Body::from_stream(upstream.bytes_stream().map_err(std::io::Error::other));
        let response = response
            .body(body)
            .map_err(|error| Refusal::Upstream(error.to_string()))?;
        Ok((route.name.clone(), response))
    }
}

async fn handle(
    State(router): State<Arc<Router>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request,
) -> Response {
    let method = request.method().to_string();
    let path = request.uri().path().to_string();
    let result = router.forward(request).await;
    let (route, status, refused) = match &result {
        Ok((route, response)) => (Some(route.clone()), response.status(), None),
        Err(refusal) => (None, refusal.status(), Some(refusal.reason())),
    };
    // The audit log: who asked for what, and what happened. Never headers or bodies.
    println!(
        "{}",
        serde_json::json!({
            "ts": SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()),
            "client": peer.ip().to_string(),
            "method": method,
            "path": path,
            "route": route,
            "status": status.as_u16(),
            "refused": refused,
        })
    );
    match result {
        Ok((_, response)) => response,
        Err(refusal) => Response::builder()
            .status(refusal.status())
            .body(Body::from(format!(
                "goose-sandbox-router: {}\n",
                refusal.reason()
            )))
            .expect("static response"),
    }
}

impl Config {
    fn check(&self) -> Result<(), String> {
        for route in &self.routes {
            if !route.prefix.starts_with('/') || route.prefix.trim_end_matches('/').is_empty() {
                return Err(format!(
                    "route '{}': prefix must be a path such as /name",
                    route.name
                ));
            }
            for inject in &route.inject {
                if inject.file.is_none() && inject.env.is_none() {
                    return Err(format!("route '{}': inject needs file or env", route.name));
                }
                if HeaderName::try_from(inject.header.as_str()).is_err() {
                    return Err(format!(
                        "route '{}': '{}' is not a header name",
                        route.name, inject.header
                    ));
                }
            }
        }
        Ok(())
    }
}

fn app(config: Config) -> Result<axum::Router, Box<dyn std::error::Error>> {
    config.check()?;
    // Redirects are not followed: a credential must never travel to a host the route
    // does not name.
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let router = Arc::new(Router { config, client });
    Ok(axum::Router::new().fallback(handle).with_state(router))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args()
        .nth(1)
        .ok_or("usage: goose-sandbox-router <config.toml>")?;
    let config: Config = toml::from_str(&std::fs::read_to_string(&path)?)?;
    let listen = config.listen;
    let app = app(config)?;
    let listener = tokio::net::TcpListener::bind(listen).await?;
    eprintln!("goose-sandbox-router listening on {listen}");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("signal handler");
        tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {} }
    })
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests;
