//! Egress router for sandboxed subagents.
//!
//! A sandbox can reach nothing but this process. A route names one upstream, and a
//! request passes only if a rule of that route allows its method and path. Credentials
//! the sandbox sends are dropped and the configured ones are added, so the sandbox never
//! holds a real secret. Everything else is refused and logged.
//!
//! A sandbox reaches a route in one of two ways:
//! - by path: `http://router/<prefix>/...`, for clients that take a base URL;
//! - by host: as an HTTPS proxy (`HTTPS_PROXY`), for clients that do not, such as git.
//!   The router ends the sandbox's TLS itself with a certificate from its own authority,
//!   which sandboxes fetch from `/ca.pem`, so these requests meet the same rules.
//!
//! The parent goose is a second kind of caller. It has listeners of its own, and a route
//! is for sandboxes unless it says it is for the parent, so what the parent may do, such
//! as push a branch, is never open to a sandbox, and the other way round.
//!
//! A rule that lets `git push` through can say what a push may do: the router reads
//! which refs the push would change before any of it goes upstream.
//!
//! A route's credential is a secret read from a file, or a token the router gets for
//! itself as a GitHub App: short-lived, and good for one repository only.
//!
//! A sandbox is known by the address it calls from, which is its pod's. A route may limit
//! how many requests one sandbox, and all of them together, may send through it.
//!
//! Where the router may ask the cluster which pod holds an address, a route can name its
//! `callers`: the namespace, service account or labels a pod must have. Other pods of the
//! cluster have listeners of their own, and every route there names its callers.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::response::Response;
use futures_util::{StreamExt, TryStreamExt};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    listen: SocketAddr,
    /// Where the HTTPS proxy listens. Without it, routes with a `host` cannot be reached.
    proxy_listen: Option<SocketAddr>,
    /// File holding the private key of the router's certificate authority, as made by
    /// `goose-sandbox-router --new-authority-key`. Without it the authority lasts only
    /// until the router stops.
    authority_key: Option<String>,
    /// Listeners for the parent goose. Only routes marked `for = "parent"` answer there.
    parent: Option<Listeners>,
    /// Lets routes name their `callers`, and gives the cluster's other pods listeners.
    cluster: Option<Cluster>,
    /// A folder whose `*.toml` files each hold more routes, so that a service can be
    /// added as a file of its own.
    routes_dir: Option<String>,
    /// Lets sandboxes run commands on other machines over SSH. Needs `[cluster]`.
    ssh: Option<ssh::Ssh>,
    #[serde(default, rename = "route")]
    routes: Vec<Route>,
}

/// A file of the routes folder.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MoreRoutes {
    #[serde(default, rename = "route")]
    routes: Vec<Route>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Listeners {
    listen: Option<SocketAddr>,
    proxy_listen: Option<SocketAddr>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Cluster {
    listen: Option<SocketAddr>,
    proxy_listen: Option<SocketAddr>,
    /// Where to ask which pod holds an address. Defaults to the cluster the router runs in.
    #[serde(default)]
    api: pods::Api,
}

/// Who a route is for, which is decided by the listener a request arrived at.
#[derive(Deserialize, Default, Clone, Copy, PartialEq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Audience {
    #[default]
    Sandbox,
    Parent,
    /// Any pod of the cluster that one of the route's `callers` describes.
    Cluster,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Route {
    name: String,
    #[serde(default, rename = "for")]
    audience: Audience,
    /// Only pods that one of these describes may use the route. Empty means whoever can
    /// reach the route's listener.
    #[serde(default)]
    callers: Vec<pods::Caller>,
    /// Requests under this path go to `upstream`, with the prefix removed.
    prefix: Option<String>,
    /// Requests the sandbox makes to this host through the proxy belong to this route.
    host: Option<String>,
    /// Defaults to `https://<host>` for a route with a host.
    upstream: Option<String>,
    /// No rules means nothing is allowed.
    #[serde(default)]
    allow: Vec<Rule>,
    #[serde(default)]
    inject: Vec<Inject>,
    #[serde(default)]
    limit: Limit,
    /// For an upstream spoken to in JSON-RPC, as an MCP server is: the log says which
    /// method each request called, and for a tool call which tool. Nothing else of the
    /// request is logged, as its arguments may be anything.
    #[serde(default)]
    log_jsonrpc_calls: bool,
    /// Sign every request as AWS services and S3-compatible stores want it, in place of
    /// whatever signature the caller made with its own keys.
    aws: Option<sign::Aws>,
    /// Show the upstream this certificate, for one that knows its callers by theirs.
    client_cert: Option<ClientCert>,
    /// Trust this authority's certificate for the upstream, and no other.
    upstream_ca_file: Option<String>,
    /// For a route whose host is `*`: connections to hosts that no other route names are
    /// passed on untouched and unread, to public addresses only. Nothing is added to
    /// them, and the log has the host alone.
    #[serde(default)]
    tunnel: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientCert {
    cert_file: String,
    key_file: String,
}

/// More of a request than this is not read to learn what it calls.
const MAX_JSONRPC_REQUEST: usize = 1024 * 1024;

/// What a JSON-RPC request calls, for the log: its method, with the tool's name for a
/// tool call. Several requests sent as one are all named.
fn jsonrpc_calls(body: &[u8]) -> String {
    fn call(request: &serde_json::Value) -> String {
        let text = |value: &serde_json::Value| -> String {
            value.as_str().unwrap_or("?").chars().take(80).collect()
        };
        let method = text(&request["method"]);
        match method.as_str() {
            "tools/call" => format!("{method} {}", text(&request["params"]["name"])),
            _ => method,
        }
    }
    match serde_json::from_slice::<serde_json::Value>(body) {
        Ok(serde_json::Value::Array(requests)) => {
            let calls: Vec<String> = requests.iter().take(20).map(call).collect();
            calls.join(", ")
        }
        Ok(request) if request.get("method").is_some() => call(&request),
        // The client answering something the upstream asked of it.
        Ok(_) => "answer".into(),
        Err(_) => "not JSON".into(),
    }
}

/// More of a body than this is not read to swap the placeholders in it.
const MAX_SWAPPED_BODY: usize = 1024 * 1024;

/// A header's value with each placeholder in it swapped for its secret, or `None` when it
/// holds none. Basic authentication is opened, swapped and closed again.
fn swapped(value: &HeaderValue, placeholders: &[(&str, &str)]) -> Option<HeaderValue> {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    let text = value.to_str().ok()?;
    let swap = |text: &str| {
        let mut out = text.to_string();
        for (placeholder, secret) in placeholders {
            out = out.replace(placeholder, secret);
        }
        (out != text).then_some(out)
    };
    let basic = text
        .strip_prefix("Basic ")
        .and_then(|encoded| STANDARD.decode(encoded.trim()).ok())
        .and_then(|pair| String::from_utf8(pair).ok());
    let real = match basic {
        Some(pair) => format!("Basic {}", STANDARD.encode(swap(&pair)?)),
        None => swap(text)?,
    };
    HeaderValue::from_str(&real).ok()
}

/// A secret as it must be written inside a body of this kind to mean itself.
fn written_for(content_type: &str, secret: &str) -> String {
    if content_type.contains("json") {
        let quoted = serde_json::Value::from(secret).to_string();
        quoted[1..quoted.len() - 1].to_string()
    } else if content_type.contains("x-www-form-urlencoded") {
        sign::escaped(secret)
    } else {
        secret.to_string()
    }
}

/// What a request called, kept with its response until the request is logged.
#[derive(Clone)]
struct Called(String);

/// How many allowed requests a route forwards. A request over a limit is answered with
/// 429 and never reaches the upstream. Counts are kept in memory and start again when
/// the router does.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Limit {
    /// By one sandbox in any minute.
    client_per_minute: Option<u32>,
    /// By one sandbox in any hour.
    client_per_hour: Option<u32>,
    /// By all sandboxes together in any day: the ceiling on what a credential can be
    /// used for, whatever the sandboxes do.
    all_per_day: Option<u32>,
}

const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(3600);
const DAY: Duration = Duration::from_secs(86400);

#[derive(Clone, Copy)]
struct Window {
    started: Instant,
    count: u32,
}

impl Window {
    fn new(now: Instant) -> Self {
        Self {
            started: now,
            count: 0,
        }
    }

    fn is_full(&mut self, now: Instant, length: Duration, limit: Option<u32>) -> bool {
        if now.duration_since(self.started) >= length {
            *self = Self::new(now);
        }
        limit.is_some_and(|limit| self.count >= limit)
    }
}

#[derive(Default)]
struct Usage {
    /// Per route and sandbox: the current minute and hour.
    clients: HashMap<(String, IpAddr), (Window, Window)>,
    /// Per route: the current day.
    routes: HashMap<String, Window>,
}

impl Usage {
    /// Counts one request, unless a limit of the route is reached; then says which.
    fn take(&mut self, route: &Route, client: IpAddr, now: Instant) -> Result<(), &'static str> {
        // Sandboxes come and go; what they leave behind is dropped once it is stale.
        if self.clients.len() > 10_000 {
            self.clients
                .retain(|_, (_, hour)| now.duration_since(hour.started) < HOUR);
        }
        let (minute, hour) = self
            .clients
            .entry((route.name.clone(), client))
            .or_insert((Window::new(now), Window::new(now)));
        let day = self
            .routes
            .entry(route.name.clone())
            .or_insert(Window::new(now));
        if minute.is_full(now, MINUTE, route.limit.client_per_minute) {
            return Err("this sandbox's requests per minute");
        }
        if hour.is_full(now, HOUR, route.limit.client_per_hour) {
            return Err("this sandbox's requests per hour");
        }
        if day.is_full(now, DAY, route.limit.all_per_day) {
            return Err("all sandboxes' requests per day");
        }
        minute.count += 1;
        hour.count += 1;
        day.count += 1;
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    /// Empty means any method.
    #[serde(default)]
    methods: Vec<String>,
    path_prefix: String,
    /// The path must also end like this, when given.
    path_suffix: Option<String>,
    /// For a rule that lets `git push` through (`.../git-receive-pack`): what a push may
    /// do. Without it, a push may do whatever the credential may.
    push: Option<Push>,
}

/// What a push through a rule may do: nothing but make new branches whose names start
/// like this. No branch is ever deleted, and no tag is touched.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Push {
    new_branches: String,
    /// A branch of that name that exists already may be moved as well, so that work on
    /// it can go on. The router cannot tell whether such a push keeps the branch's
    /// history: where that matters, the host's branch protection has to refuse it.
    #[serde(default)]
    may_move: bool,
}

/// A push states what it wants done to which refs before it sends any objects. More than
/// this many bytes of that is no push the router lets through.
const MAX_PUSH_COMMANDS: usize = 64 * 1024;

/// One thing a push asks for: move `name` from the commit `old` to the commit `new`.
#[derive(Debug, PartialEq)]
struct RefUpdate {
    old: String,
    new: String,
    name: String,
}

/// Reads what a push asks for from the start of its request, as git writes it: lines
/// that each begin with their own length, ended by `0000`. `None` means the end has not
/// arrived yet.
fn ref_updates(body: &[u8]) -> Result<Option<Vec<RefUpdate>>, &'static str> {
    let mut updates = Vec::new();
    let mut at = 0;
    loop {
        let Some(length) = body.get(at..at + 4) else {
            return Ok(None);
        };
        let length = std::str::from_utf8(length)
            .ok()
            .and_then(|digits| usize::from_str_radix(digits, 16).ok())
            .ok_or("it is not a push")?;
        if length == 0 {
            return Ok(Some(updates));
        }
        if length < 4 {
            return Err("it is not a push");
        }
        let Some(line) = body.get(at + 4..at + length) else {
            return Ok(None);
        };
        at += length;
        // The first line carries the client's capabilities after a zero byte.
        let line = line.split(|byte| *byte == 0).next().unwrap_or_default();
        let line = std::str::from_utf8(line).map_err(|_| "it is not a push")?;
        let mut words = line.trim_end_matches('\n').split(' ');
        match (words.next(), words.next(), words.next(), words.next()) {
            (Some("shallow"), Some(_), None, None) => {}
            (Some(old), Some(new), Some(name), None) => updates.push(RefUpdate {
                old: old.to_string(),
                new: new.to_string(),
                name: name.to_string(),
            }),
            _ => return Err("it holds something other than ref updates"),
        }
    }
}

impl Push {
    fn permits(&self, update: &RefUpdate) -> Result<(), String> {
        let zero = |id: &str| !id.is_empty() && id.bytes().all(|byte| byte == b'0');
        let branch = update.name.strip_prefix("refs/heads/");
        if !branch.is_some_and(|branch| branch.starts_with(&self.new_branches)) {
            return Err(format!(
                "{} is not a branch named {}...",
                update.name, self.new_branches
            ));
        }
        if !zero(&update.old) && !self.may_move {
            return Err(format!("{} exists already", update.name));
        }
        if zero(&update.new) {
            return Err(format!("{} would be deleted", update.name));
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inject {
    /// Where the secret goes. One of three: sent as this header;
    header: Option<String>,
    /// or added to the query under this name;
    query: Option<String>,
    /// or written wherever the caller wrote this placeholder: in a header, in the
    /// user or password of HTTP Basic authentication, or in the query.
    placeholder: Option<String>,
    /// A placeholder is also looked for in the body, if that is text of at most 1 MiB.
    #[serde(default)]
    in_body: bool,
    /// Put before the secret, such as "Bearer ".
    #[serde(default)]
    value_prefix: String,
    /// Read on every request, so a rotated secret is picked up without a restart.
    file: Option<String>,
    env: Option<String>,
    /// Sends the secret as the password of HTTP Basic authentication for this user, as
    /// git over HTTPS wants it, and not as it is.
    basic_user: Option<String>,
    /// The secret is a token the router gets as this GitHub App, in place of `file`.
    github_app: Option<GithubApp>,
    /// The secret is a token the router gets from an OAuth token endpoint.
    oauth: Option<Oauth>,
}

/// An OAuth client the router acts as. With a refresh token it asks on behalf of the
/// user who granted that; without, for itself (client credentials). The token is kept
/// until shortly before it ends. Where the endpoint hands out a new refresh token each
/// time, the newest is kept in memory only: after a restart the one in the file must
/// still be good.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Oauth {
    token_url: String,
    client_id: String,
    client_secret_file: Option<String>,
    refresh_token_file: Option<String>,
    scope: Option<String>,
    /// Where a refresh token the endpoint replaces is written, for endpoints that let
    /// each be used once: the Secret value `refresh_token_file` is mounted from, so the
    /// router still holds a usable one after a restart. Needs `[cluster]`.
    keep_in: Option<Kept>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Kept {
    namespace: String,
    secret: String,
    key: String,
}

impl Oauth {
    /// A token and how long it lasts, with the refresh token to use next time if the
    /// endpoint gave a new one.
    async fn token(
        &self,
        client: &reqwest::Client,
        refresh_token: Option<&str>,
    ) -> Result<(String, Duration, Option<String>), String> {
        let secret = match &self.client_secret_file {
            Some(file) => Some(std::fs::read_to_string(file).map_err(|error| error.to_string())?),
            None => None,
        };
        let mut form = vec![("client_id", self.client_id.as_str())];
        match refresh_token {
            Some(token) => form.extend([("grant_type", "refresh_token"), ("refresh_token", token)]),
            None => form.push(("grant_type", "client_credentials")),
        }
        if let Some(secret) = &secret {
            form.push(("client_secret", secret.trim()));
        }
        if let Some(scope) = &self.scope {
            form.push(("scope", scope));
        }
        let response = client
            .post(&self.token_url)
            .form(&form)
            .send()
            .await
            .map_err(|error| error.without_url().to_string())?;
        let status = response.status();
        if !status.is_success() {
            return Err(format!("the token endpoint answered {status}"));
        }
        let granted: serde_json::Value = response
            .json()
            .await
            .map_err(|error| error.without_url().to_string())?;
        // Some endpoints answer 200 and say in the body that they refused.
        if granted["ok"] == false {
            let why = granted["error"].as_str().unwrap_or("no reason given");
            return Err(format!("the token endpoint refused: {why}"));
        }
        let token = granted["access_token"]
            .as_str()
            .ok_or("no access token in the answer")?;
        let lasts = Duration::from_secs(granted["expires_in"].as_u64().unwrap_or(3600));
        // Asked for again a little early, and never kept for less than a minute.
        let kept = lasts.saturating_sub(lasts / 10).max(MINUTE);
        Ok((
            token.to_string(),
            kept,
            granted["refresh_token"].as_str().map(str::to_string),
        ))
    }
}

/// A GitHub App the router acts as. The token it gets is limited to one repository and
/// to reading and writing its contents, whatever else the app is installed on, and is
/// replaced before its hour is over.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GithubApp {
    /// The app's id, which is no secret.
    id: String,
    /// File holding the app's private key, as GitHub gives it.
    key_file: String,
    /// `owner/name`. The app must be installed on it.
    repository: String,
    #[serde(default = "github_api")]
    api: String,
}

fn github_api() -> String {
    "https://api.github.com".to_string()
}

/// GitHub's tokens last an hour.
const TOKEN_KEPT: Duration = Duration::from_secs(50 * 60);

impl GithubApp {
    /// The signed statement that the router is the app, as GitHub wants it.
    fn assertion(&self) -> Result<String, String> {
        use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
        use base64::Engine;
        let pem = std::fs::read_to_string(&self.key_file).map_err(|error| error.to_string())?;
        let encoded: String = pem
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect();
        let der = STANDARD
            .decode(encoded.trim())
            .map_err(|_| "the key is not PEM".to_string())?;
        let key = ring::signature::RsaKeyPair::from_pkcs8(&der)
            .or_else(|_| ring::signature::RsaKeyPair::from_der(&der))
            .map_err(|_| "the key is not an RSA private key".to_string())?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| error.to_string())?
            .as_secs();
        let claims = serde_json::json!({"iss": self.id, "iat": now - 30, "exp": now + 300});
        let unsigned = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","typ":"JWT"}"#),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let mut signature = vec![0; key.public().modulus_len()];
        key.sign(
            &ring::signature::RSA_PKCS1_SHA256,
            &ring::rand::SystemRandom::new(),
            unsigned.as_bytes(),
            &mut signature,
        )
        .map_err(|_| "signing failed".to_string())?;
        Ok(format!("{unsigned}.{}", URL_SAFE_NO_PAD.encode(signature)))
    }

    async fn token(&self, client: &reqwest::Client) -> Result<String, String> {
        let assertion = self.assertion()?;
        let api = self.api.trim_end_matches('/');
        let name = self
            .repository
            .split_once('/')
            .map(|(_, name)| name)
            .ok_or("repository must be owner/name")?;
        let ask = |request: reqwest::RequestBuilder| {
            request
                .bearer_auth(&assertion)
                .header("accept", "application/vnd.github+json")
                .header("user-agent", "goose-sandbox-router")
        };
        let answer = |what: &'static str, response: reqwest::Result<reqwest::Response>| async move {
            let response = response.map_err(|error| error.without_url().to_string())?;
            let status = response.status();
            if !status.is_success() {
                return Err(format!("GitHub answered {status} for the {what}"));
            }
            response
                .json::<serde_json::Value>()
                .await
                .map_err(|error| error.without_url().to_string())
        };
        let installation = answer(
            "installation",
            ask(client.get(format!("{api}/repos/{}/installation", self.repository)))
                .send()
                .await,
        )
        .await?;
        let installation = installation["id"].as_u64().ok_or("no installation id")?;
        let granted = answer(
            "token",
            ask(client.post(format!(
                "{api}/app/installations/{installation}/access_tokens"
            )))
            .json(&serde_json::json!({
                "repositories": [name],
                "permissions": {"contents": "write"},
            }))
            .send()
            .await,
        )
        .await?;
        granted["token"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| "no token in GitHub's answer".to_string())
    }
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
    authority: Authority,
    pods: Option<pods::Pods>,
    usage: Mutex<Usage>,
    /// Tokens the router got for itself, as a GitHub App or an OAuth client, with when
    /// each stops being used.
    tokens: tokio::sync::Mutex<HashMap<String, (String, Instant)>>,
    /// The newest refresh token of each OAuth client, with the one from its file that it
    /// came from: a changed file wins.
    refresh_tokens: Mutex<HashMap<String, (String, String)>>,
    /// Clients for routes that need their own certificate or authority, by route.
    clients: HashMap<String, reqwest::Client>,
}

enum Refusal {
    NoRoute,
    BadPath,
    NotAllowed(String),
    Push(String, String),
    Limited(String, &'static str),
    Secret(String),
    Upstream(String),
}

impl Refusal {
    fn status(&self) -> StatusCode {
        match self {
            Refusal::NoRoute | Refusal::NotAllowed(_) | Refusal::Push(..) => StatusCode::FORBIDDEN,
            Refusal::BadPath => StatusCode::BAD_REQUEST,
            Refusal::Limited(..) => StatusCode::TOO_MANY_REQUESTS,
            Refusal::Secret(_) | Refusal::Upstream(_) => StatusCode::BAD_GATEWAY,
        }
    }

    fn reason(&self) -> String {
        match self {
            Refusal::NoRoute => "no route for this path".into(),
            Refusal::BadPath => "path is not in plain form".into(),
            Refusal::NotAllowed(route) => format!("not allowed by route '{route}'"),
            Refusal::Push(route, why) => format!("push refused by route '{route}': {why}"),
            Refusal::Limited(route, limit) => {
                format!("route '{route}' has reached its limit on {limit}")
            }
            Refusal::Secret(route) => format!("credential for route '{route}' is unavailable"),
            Refusal::Upstream(error) => format!("upstream failed: {error}"),
        }
    }
}

/// A path that could mean something else upstream than it does to the rules is refused.
/// An escaped character is let through where it is an ordinary one written the long way,
/// as Go's module proxy has `%21` for `!`; an escaped slash, dot, backslash or percent
/// sign could change where the path leads, and is not.
fn is_plain(path: &str) -> bool {
    let escapes_are_plain = path.split('%').skip(1).all(|after| {
        after
            .get(..2)
            .and_then(|digits| u8::from_str_radix(digits, 16).ok())
            .is_some_and(|byte| byte.is_ascii_graphic() && !b"/\\.%".contains(&byte))
    });
    escapes_are_plain
        && !path.contains("//")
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
    fn open_to(&self, caller: Option<&pods::Pod>) -> bool {
        self.callers.is_empty()
            || caller.is_some_and(|pod| self.callers.iter().any(|caller| caller.matches(pod)))
    }

    fn rule(&self, method: &str, path: &str) -> Option<&Rule> {
        self.allow.iter().find(|rule| {
            (rule.methods.is_empty() || rule.methods.iter().any(|m| m.eq_ignore_ascii_case(method)))
                && under(path, &rule.path_prefix)
                && rule
                    .path_suffix
                    .as_ref()
                    .is_none_or(|suffix| path.ends_with(suffix.as_str()))
        })
    }
}

impl Inject {
    fn secret(&self) -> Option<String> {
        match (&self.file, &self.env) {
            (Some(file), _) => std::fs::read_to_string(file).ok(),
            (None, Some(env)) => std::env::var(env).ok(),
            (None, None) => None,
        }
    }

    fn value(&self, secret: &str) -> Option<HeaderValue> {
        let secret = secret.trim();
        if secret.is_empty() {
            return None;
        }
        let value = match &self.basic_user {
            Some(user) => {
                use base64::Engine;
                let pair =
                    base64::engine::general_purpose::STANDARD.encode(format!("{user}:{secret}"));
                format!("Basic {pair}")
            }
            None => format!("{}{}", self.value_prefix, secret),
        };
        let mut value = HeaderValue::from_str(&value).ok()?;
        value.set_sensitive(true);
        Some(value)
    }
}

impl Router {
    async fn secret(&self, inject: &Inject) -> Option<String> {
        let (key, what) = match (&inject.github_app, &inject.oauth) {
            (Some(app), _) => (format!("app {} {}", app.id, app.repository), "github_app"),
            (None, Some(oauth)) => (
                format!("oauth {} {}", oauth.token_url, oauth.client_id),
                "oauth",
            ),
            (None, None) => return inject.secret(),
        };
        // Held while a token is fetched, so requests arriving together fetch one.
        let mut tokens = self.tokens.lock().await;
        if let Some((token, until)) = tokens.get(&key) {
            if Instant::now() < *until {
                return Some(token.clone());
            }
        }
        let got = match (&inject.github_app, &inject.oauth) {
            (Some(app), _) => app
                .token(&self.client)
                .await
                .map(|token| (token, TOKEN_KEPT)),
            (None, Some(oauth)) => self.oauth_token(&key, oauth).await,
            (None, None) => return None,
        };
        match got {
            Ok((token, kept)) => {
                tokens.insert(key, (token.clone(), Instant::now() + kept));
                Some(token)
            }
            Err(error) => {
                eprintln!("{}", serde_json::json!({what: key, "error": error}));
                None
            }
        }
    }

    async fn oauth_token(&self, key: &str, oauth: &Oauth) -> Result<(String, Duration), String> {
        let refresh = match &oauth.refresh_token_file {
            Some(file) => {
                let filed = std::fs::read_to_string(file)
                    .map_err(|error| error.to_string())?
                    .trim()
                    .to_string();
                let newest = self
                    .refresh_tokens
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .get(key)
                    .filter(|(from, _)| *from == filed)
                    .map(|(_, newest)| newest.clone());
                Some((filed.clone(), newest.unwrap_or(filed)))
            }
            None => None,
        };
        let (token, kept, renewed) = oauth
            .token(
                &self.client,
                refresh.as_ref().map(|(_, token)| token.as_str()),
            )
            .await?;
        if let (Some((filed, _)), Some(renewed)) = (refresh, renewed) {
            if let Some(kept) = &oauth.keep_in {
                let written = match &self.pods {
                    Some(pods) => {
                        pods.keep(&kept.namespace, &kept.secret, &kept.key, &renewed)
                            .await
                    }
                    None => Err("no [cluster] to write it to".to_string()),
                };
                // The token still works until the router restarts; after that only the
                // written one would.
                if let Err(error) = written {
                    eprintln!(
                        "{}",
                        serde_json::json!({"oauth": key, "error": format!("the renewed refresh token was not kept: {error}")})
                    );
                }
            }
            self.refresh_tokens
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .insert(key.to_string(), (filed, renewed));
        }
        Ok((token, kept))
    }

    /// A request that names its route by path prefix.
    async fn by_path(
        &self,
        audience: Audience,
        client: IpAddr,
        caller: Option<&pods::Pod>,
        request: Request,
    ) -> Result<(String, Response), Refusal> {
        let path = request.uri().path().to_string();
        if !is_plain(&path) {
            return Err(Refusal::BadPath);
        }
        let (route, prefix) = self
            .config
            .routes
            .iter()
            .filter(|route| route.audience == audience && route.open_to(caller))
            .filter_map(|route| Some((route, route.prefix.as_deref()?)))
            .find(|(_, prefix)| under(&path, prefix))
            .ok_or(Refusal::NoRoute)?;
        let rest = &path[prefix.trim_end_matches('/').len()..];
        let rest = if rest.is_empty() { "/" } else { rest };
        self.forward(route, client, rest.to_string(), request).await
    }

    /// A request that arrived through the proxy for `host`. The route is chosen by the
    /// host the sandbox connected to, never by a header inside the request.
    async fn by_host(
        &self,
        audience: Audience,
        client: IpAddr,
        caller: Option<&pods::Pod>,
        host: &str,
        request: Request,
    ) -> Result<(String, Response), Refusal> {
        let path = request.uri().path().to_string();
        if !is_plain(&path) {
            return Err(Refusal::BadPath);
        }
        // Several routes may share a host, one per repository say: the one whose rules
        // allow the request takes it.
        let method = request.method().as_str();
        let routes = || {
            self.routes_for_host(audience, host)
                .filter(|route| route.open_to(caller))
        };
        let route = routes()
            .find(|route| route.rule(method, &path).is_some())
            .or_else(|| routes().next())
            .ok_or(Refusal::NoRoute)?;
        self.forward(route, client, path, request).await
    }

    fn routes_for_host<'a>(
        &'a self,
        audience: Audience,
        host: &'a str,
    ) -> impl Iterator<Item = &'a Route> {
        self.config.routes.iter().filter(move |route| {
            route.audience == audience
                && route
                    .host
                    .as_deref()
                    .is_some_and(|name| name.eq_ignore_ascii_case(host))
        })
    }

    async fn forward(
        &self,
        route: &Route,
        client: IpAddr,
        rest: String,
        request: Request,
    ) -> Result<(String, Response), Refusal> {
        let rule = route
            .rule(request.method().as_str(), &rest)
            .ok_or_else(|| Refusal::NotAllowed(route.name.clone()))?;
        let (request, body) = request.into_parts();
        let mut body = body.into_data_stream();
        // What has been read of the body to judge a push, and is sent on before the rest.
        let mut read = Vec::new();
        if let Some(push) = &rule.push {
            let refused = |why: String| Refusal::Push(route.name.clone(), why);
            if request.headers.contains_key("content-encoding") {
                return Err(refused("it is encoded".into()));
            }
            let updates = loop {
                match ref_updates(&read).map_err(|why| refused(why.into()))? {
                    Some(updates) => break updates,
                    None if read.len() > MAX_PUSH_COMMANDS => {
                        return Err(refused("it asks for too much at once".into()))
                    }
                    None => match body.next().await {
                        Some(Ok(more)) => read.extend_from_slice(&more),
                        _ => return Err(refused("it ended early".into())),
                    },
                }
            };
            for update in &updates {
                push.permits(update).map_err(refused)?;
            }
        }
        let mut called = None;
        if route.log_jsonrpc_calls && request.method == axum::http::Method::POST {
            while read.len() <= MAX_JSONRPC_REQUEST {
                match body.next().await {
                    Some(Ok(more)) => read.extend_from_slice(&more),
                    Some(Err(_)) => return Err(Refusal::Upstream("request ended early".into())),
                    None => break,
                }
            }
            called = Some(Called(if read.len() > MAX_JSONRPC_REQUEST {
                "larger than is read".into()
            } else {
                jsonrpc_calls(&read)
            }));
        }
        self.usage
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take(route, client, Instant::now())
            .map_err(|limit| Refusal::Limited(route.name.clone(), limit))?;

        let no_secret = || Refusal::Secret(route.name.clone());
        let mut secrets = Vec::new();
        for inject in &route.inject {
            let secret = self.secret(inject).await.ok_or_else(no_secret)?;
            let secret = secret.trim().to_string();
            if secret.is_empty() {
                return Err(no_secret());
            }
            secrets.push((inject, secret));
        }
        let placeholders: Vec<(&str, &str)> = secrets
            .iter()
            .filter_map(|(inject, secret)| Some((inject.placeholder.as_deref()?, secret.as_str())))
            .collect();

        // A request for the route's prefix itself goes to the upstream as it is written,
        // without a slash added that the upstream may not know.
        let at_the_prefix = rest == "/" && !request.uri.path().ends_with('/');
        let rest_upstream = if at_the_prefix { "" } else { rest.as_str() };
        let base = route.upstream();
        let base = base.trim_end_matches('/');
        let mut query = request.uri.query().unwrap_or_default().to_string();
        for (placeholder, secret) in &placeholders {
            query = query.replace(placeholder, &sign::escaped(secret));
        }
        for (inject, secret) in &secrets {
            if let Some(name) = &inject.query {
                if !query.is_empty() {
                    query.push('&');
                }
                query.push_str(&format!("{name}={}", sign::escaped(secret)));
            }
        }
        let mut url = format!("{base}{rest_upstream}");
        if !query.is_empty() {
            url.push('?');
            url.push_str(&query);
        }

        let injected: HashSet<HeaderName> = route
            .inject
            .iter()
            .filter_map(|inject| HeaderName::try_from(inject.header.as_deref()?).ok())
            .collect();
        let mut headers = reqwest::header::HeaderMap::new();
        for (name, value) in &request.headers {
            if injected.contains(name) || (route.aws.is_some() && name == "x-amz-date") {
                continue;
            }
            // A credential the caller wrote is only passed on if it is made of a
            // placeholder, and then with the real secret in its place.
            match swapped(value, &placeholders) {
                Some(mut real) => {
                    real.set_sensitive(true);
                    headers.append(name.clone(), real);
                }
                None if !DROPPED.contains(&name.as_str()) => {
                    headers.append(name.clone(), value.clone());
                }
                None => {}
            }
        }
        for (inject, secret) in &secrets {
            let Some(header) = &inject.header else {
                continue;
            };
            let name = HeaderName::try_from(header.as_str()).map_err(|_| no_secret())?;
            headers.insert(name, inject.value(secret).ok_or_else(no_secret)?);
        }
        if let Some(aws) = &route.aws {
            let host = base
                .split_once("://")
                .map_or(base, |(_, rest)| rest)
                .split('/')
                .next()
                .unwrap_or_default();
            let path = url
                .split_once("://")
                .and_then(|(_, rest)| rest.find('/').map(|at| &rest[at..]))
                .unwrap_or("/");
            let path = path.split('?').next().unwrap_or("/");
            let amz_headers = headers
                .iter()
                .filter(|(name, _)| name.as_str().starts_with("x-amz-"))
                .filter_map(|(name, value)| {
                    Some((name.to_string(), value.to_str().ok()?.to_string()))
                })
                .collect();
            let signed = aws
                .sign(sign::Signed {
                    method: request.method.as_str(),
                    host,
                    path,
                    query: &query,
                    amz_headers,
                })
                .map_err(|why| {
                    eprintln!("{}", serde_json::json!({"route": route.name, "sign": why}));
                    no_secret()
                })?;
            for (name, value) in signed {
                let mut value = HeaderValue::from_str(&value).map_err(|_| no_secret())?;
                value.set_sensitive(name == "authorization");
                headers.insert(name, value);
            }
        }

        // A body is read whole to have its placeholders swapped only where that is asked
        // for and it is small; otherwise it is passed on as it arrives.
        let in_body: Vec<(&str, &str)> = secrets
            .iter()
            .filter(|(inject, _)| inject.in_body)
            .filter_map(|(inject, secret)| Some((inject.placeholder.as_deref()?, secret.as_str())))
            .collect();
        // The length the caller gave holds unless the body is rewritten here. It is passed
        // on, since some servers refuse a body sent in pieces of unknown length.
        let mut length = request
            .headers
            .get("content-length")
            .and_then(|length| length.to_str().ok()?.parse::<u64>().ok());
        if !in_body.is_empty() && !request.headers.contains_key("content-encoding") {
            let mut whole = true;
            while read.len() <= MAX_SWAPPED_BODY {
                match body.next().await {
                    Some(Ok(more)) => read.extend_from_slice(&more),
                    Some(Err(_)) => return Err(Refusal::Upstream("request ended early".into())),
                    None => break,
                }
            }
            whole &= read.len() <= MAX_SWAPPED_BODY;
            if let (true, Ok(text)) = (whole, std::str::from_utf8(&read)) {
                let kind = request
                    .headers
                    .get("content-type")
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or_default();
                let mut text = text.to_string();
                for (placeholder, secret) in &in_body {
                    text = text.replace(placeholder, &written_for(kind, secret));
                }
                read = text.into_bytes();
            }
            length = whole.then_some(read.len() as u64);
        }

        // A request that says it has no body is sent with none: a body of unknown length
        // on a GET is refused by some servers, as a broken request.
        let bodiless = read.is_empty()
            && !request.headers.contains_key("transfer-encoding")
            && request
                .headers
                .get("content-length")
                .is_none_or(|length| length.as_bytes() == b"0");
        let mut upstream = self
            .clients
            .get(&route.name)
            .unwrap_or(&self.client)
            .request(request.method, url)
            .headers(headers);
        if !bodiless {
            // A small body of known length is sent whole, as most clients send it: at
            // least one large public API hangs up on a body that arrives as a stream.
            if length.is_some_and(|length| length <= MAX_SWAPPED_BODY as u64) {
                while read.len() <= MAX_SWAPPED_BODY {
                    match body.next().await {
                        Some(Ok(more)) => read.extend_from_slice(&more),
                        Some(Err(_)) => {
                            return Err(Refusal::Upstream("request ended early".into()))
                        }
                        None => break,
                    }
                }
                upstream = upstream.body(read);
            } else {
                if let Some(length) = length {
                    upstream = upstream.header("content-length", length);
                }
                let read = futures_util::stream::once(async move {
                    Ok::<_, axum::Error>(axum::body::Bytes::from(read))
                });
                upstream = upstream.body(reqwest::Body::wrap_stream(read.chain(body)));
            }
        }
        let upstream = upstream.send().await.map_err(|error| {
            let error = error.without_url();
            let mut why = error.to_string();
            let mut source = std::error::Error::source(&error);
            while let Some(cause) = source {
                why.push_str(&format!(": {cause}"));
                source = cause.source();
            }
            Refusal::Upstream(why)
        })?;

        let mut response = Response::builder().status(upstream.status());
        for (name, value) in upstream.headers() {
            // A cookie the upstream sets is a credential too, and stays out of the sandbox.
            if !DROPPED.contains(&name.as_str()) && name != "set-cookie" {
                response = response.header(name, value);
            }
        }
        let body = Body::from_stream(upstream.bytes_stream().map_err(std::io::Error::other));
        let mut response = response
            .body(body)
            .map_err(|error| Refusal::Upstream(error.to_string()))?;
        if let Some(called) = called {
            response.extensions_mut().insert(called);
        }
        Ok((route.name.clone(), response))
    }

    /// The pod a request comes from, asked for only where some route cares.
    async fn caller(&self, audience: Audience, address: IpAddr) -> Option<Arc<pods::Pod>> {
        let cares = self
            .config
            .routes
            .iter()
            .any(|route| route.audience == audience && !route.callers.is_empty());
        match &self.pods {
            Some(pods) if cares => pods.at(address).await,
            _ => None,
        }
    }

    /// The tunnel route open to whoever calls from this address, if there is one.
    async fn tunnel_for(&self, audience: Audience, address: IpAddr) -> Option<&Route> {
        let caller = self.caller(audience, address).await;
        self.config.routes.iter().find(|route| {
            route.tunnel && route.audience == audience && route.open_to(caller.as_deref())
        })
    }

    /// Counts one use of a route against its limits.
    fn count(&self, route: &Route, client: IpAddr) -> Result<(), &'static str> {
        self.usage
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take(route, client, Instant::now())
    }

    /// Answers one request and writes its line in the audit log: who asked for what, and
    /// what happened. Never headers or bodies, but for what a route's `log_jsonrpc_calls`
    /// takes from a body.
    async fn answer(
        &self,
        audience: Audience,
        peer: SocketAddr,
        host: Option<&str>,
        request: Request,
    ) -> Response {
        let method = request.method().to_string();
        let path = request.uri().path().to_string();
        let caller = self.caller(audience, peer.ip()).await;
        let pod = caller.as_deref();
        let result = match host {
            Some(host) => self.by_host(audience, peer.ip(), pod, host, request).await,
            None => self.by_path(audience, peer.ip(), pod, request).await,
        };
        let (route, status, refused) = match &result {
            Ok((route, response)) => (Some(route.clone()), response.status(), None),
            Err(refusal) => (None, refusal.status(), Some(refusal.reason())),
        };
        let called = result
            .as_ref()
            .ok()
            .and_then(|(_, response)| response.extensions().get::<Called>())
            .map(|called| called.0.clone());
        let outcome = Outcome {
            status,
            refused,
            called,
            caller: pod.map(|pod| format!("{}/{}", pod.namespace, pod.name)),
        };
        audit(peer, host, &method, &path, route, outcome);
        match result {
            Ok((_, response)) => response,
            Err(refusal) => refused_response(refusal.status(), &refusal.reason()),
        }
    }
}

/// How a request ended, for its line in the log.
struct Outcome {
    status: StatusCode,
    refused: Option<String>,
    called: Option<String>,
    caller: Option<String>,
}

fn audit(
    peer: SocketAddr,
    host: Option<&str>,
    method: &str,
    path: &str,
    route: Option<String>,
    outcome: Outcome,
) {
    println!(
        "{}",
        serde_json::json!({
            "ts": SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()),
            "client": peer.ip().to_string(),
            "caller": outcome.caller,
            "host": host,
            "method": method,
            "path": path,
            "route": route,
            "status": outcome.status.as_u16(),
            "refused": outcome.refused,
            "called": outcome.called,
        })
    );
}

fn refused_response(status: StatusCode, reason: &str) -> Response {
    Response::builder()
        .status(status)
        .body(Body::from(format!("goose-sandbox-router: {reason}\n")))
        .expect("static response")
}

async fn handle(
    State((router, audience)): State<(Arc<Router>, Audience)>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request,
) -> Response {
    if request.method() == axum::http::Method::GET && request.uri().path() == "/ca.pem" {
        return Response::builder()
            .header("content-type", "application/x-pem-file")
            .body(Body::from(router.authority.pem.clone()))
            .expect("static response");
    }
    if audience == Audience::Sandbox && request.uri().path().starts_with("/ssh/") {
        if let (Some(ssh), Some(pods)) = (&router.config.ssh, &router.pods) {
            return ssh.answer(pods, peer, request).await;
        }
    }
    router.answer(audience, peer, None, request).await
}

impl Config {
    fn check(&self) -> Result<(), String> {
        for route in &self.routes {
            match (&route.prefix, &route.host) {
                (Some(prefix), None) => {
                    if !prefix.starts_with('/') || prefix.trim_end_matches('/').is_empty() {
                        return Err(format!(
                            "route '{}': prefix must be a path such as /name",
                            route.name
                        ));
                    }
                    if route.upstream.is_none() {
                        return Err(format!("route '{}': needs an upstream", route.name));
                    }
                }
                (None, Some(host)) => {
                    if host != "*" && (host.is_empty() || host.contains(['/', ':', '*'])) {
                        return Err(format!(
                            "route '{}': host must be one exact host name",
                            route.name
                        ));
                    }
                }
                _ => {
                    return Err(format!(
                        "route '{}': needs either a prefix or a host",
                        route.name
                    ))
                }
            }
            if !route.callers.is_empty() && self.cluster.is_none() {
                return Err(format!(
                    "route '{}': callers need a [cluster] section",
                    route.name
                ));
            }
            if route.audience == Audience::Cluster && route.callers.is_empty() {
                return Err(format!(
                    "route '{}': a route for the cluster must name its callers",
                    route.name
                ));
            }
            if route.tunnel != (route.host.as_deref() == Some("*")) {
                return Err(format!(
                    "route '{}': a tunnel is a route with host \"*\", and the other way round",
                    route.name
                ));
            }
            if route.tunnel
                && (route.callers.is_empty() || !route.allow.is_empty() || !route.inject.is_empty())
            {
                return Err(format!(
                    "route '{}': a tunnel names its callers and has no rules or credentials",
                    route.name
                ));
            }
            for inject in &route.inject {
                let sources = [
                    inject.file.is_some(),
                    inject.env.is_some(),
                    inject.github_app.is_some(),
                    inject.oauth.is_some(),
                ];
                if sources.iter().filter(|given| **given).count() != 1 {
                    return Err(format!(
                        "route '{}': inject needs one of file, env, github_app or oauth",
                        route.name
                    ));
                }
                let places = [
                    inject.header.is_some(),
                    inject.query.is_some(),
                    inject.placeholder.is_some(),
                ];
                if places.iter().filter(|given| **given).count() != 1 {
                    return Err(format!(
                        "route '{}': inject needs one of header, query or placeholder",
                        route.name
                    ));
                }
                if inject
                    .placeholder
                    .as_ref()
                    .is_some_and(|text| text.len() < 8)
                {
                    return Err(format!(
                        "route '{}': a placeholder needs at least 8 characters",
                        route.name
                    ));
                }
                if inject.in_body && inject.placeholder.is_none() {
                    return Err(format!(
                        "route '{}': in_body goes with a placeholder",
                        route.name
                    ));
                }
                if let Some(app) = &inject.github_app {
                    if !app.repository.contains('/') {
                        return Err(format!(
                            "route '{}': github_app repository must be owner/name",
                            route.name
                        ));
                    }
                }
                if let Some(header) = &inject.header {
                    if HeaderName::try_from(header.as_str()).is_err() {
                        return Err(format!(
                            "route '{}': '{header}' is not a header name",
                            route.name
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}

impl Route {
    fn upstream(&self) -> String {
        match (&self.upstream, &self.host) {
            (Some(upstream), _) => upstream.clone(),
            (None, Some(host)) => format!("https://{host}"),
            (None, None) => String::new(),
        }
    }
}

fn router(mut config: Config) -> Result<Arc<Router>, Box<dyn std::error::Error>> {
    if let Some(folder) = &config.routes_dir {
        let mut files: Vec<_> = std::fs::read_dir(folder)
            .map_err(|error| format!("routes_dir {folder}: {error}"))?
            .filter_map(|entry| Some(entry.ok()?.path()))
            .filter(|path| path.extension().is_some_and(|kind| kind == "toml"))
            .collect();
        files.sort();
        for file in files {
            let more: MoreRoutes = toml::from_str(&std::fs::read_to_string(&file)?)
                .map_err(|error| format!("{}: {error}", file.display()))?;
            config.routes.extend(more.routes);
        }
    }
    config.check()?;
    if let Some(ssh) = &config.ssh {
        if config.cluster.is_none() {
            return Err("[ssh] needs [cluster], to know who is asking".into());
        }
        ssh.prepare()?;
    }
    let mut clients = HashMap::new();
    for route in &config.routes {
        if route.client_cert.is_none() && route.upstream_ca_file.is_none() {
            continue;
        }
        let mut client = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none());
        if let Some(file) = &route.upstream_ca_file {
            let ca = std::fs::read(file).map_err(|error| format!("{file}: {error}"))?;
            client = client
                .tls_built_in_root_certs(false)
                .add_root_certificate(reqwest::Certificate::from_pem(&ca)?);
        }
        if let Some(cert) = &route.client_cert {
            let mut pem = std::fs::read(&cert.cert_file)
                .map_err(|error| format!("{}: {error}", cert.cert_file))?;
            pem.push(b'\n');
            pem.extend(
                std::fs::read(&cert.key_file)
                    .map_err(|error| format!("{}: {error}", cert.key_file))?,
            );
            client = client.identity(reqwest::Identity::from_pem(&pem)?);
        }
        clients.insert(route.name.clone(), client.build()?);
    }
    // Redirects are not followed: a credential must never travel to a host the route
    // does not name.
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let authority = match &config.authority_key {
        Some(file) => {
            let key = std::fs::read_to_string(file)
                .map_err(|error| format!("authority_key {file}: {error}"))?;
            Authority::new(Some(&key))?
        }
        None => Authority::new(None)?,
    };
    let pods = match config.cluster.take() {
        Some(cluster) => {
            let pods = pods::Pods::new(cluster.api)?;
            config.cluster = Some(Cluster {
                api: pods::Api::default(),
                ..cluster
            });
            Some(pods)
        }
        None => None,
    };
    Ok(Arc::new(Router {
        config,
        client,
        authority,
        pods,
        usage: Mutex::default(),
        tokens: tokio::sync::Mutex::default(),
        refresh_tokens: Mutex::default(),
        clients,
    }))
}

fn app(router: Arc<Router>, audience: Audience) -> axum::Router {
    axum::Router::new()
        .fallback(handle)
        .with_state((router, audience))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args()
        .nth(1)
        .ok_or("usage: goose-sandbox-router <config.toml> | --new-authority-key")?;
    if path == "--new-authority-key" {
        print!("{}", rcgen::KeyPair::generate()?.serialize_pem());
        return Ok(());
    }
    let config: Config = toml::from_str(&std::fs::read_to_string(&path)?)?;
    let listen = config.listen;
    let proxy_listen = config.proxy_listen;
    let router = router(config)?;
    if let Some(proxy_listen) = proxy_listen {
        let listener = tokio::net::TcpListener::bind(proxy_listen).await?;
        eprintln!("goose-sandbox-router proxying on {proxy_listen}");
        tokio::spawn(proxy::serve(listener, router.clone(), Audience::Sandbox));
    }
    let parent = router.config.parent.as_ref();
    let cluster = router.config.cluster.as_ref();
    let others = [
        (
            Audience::Parent,
            "the parent",
            parent.and_then(|parent| parent.listen),
            parent.and_then(|parent| parent.proxy_listen),
        ),
        (
            Audience::Cluster,
            "the cluster",
            cluster.and_then(|cluster| cluster.listen),
            cluster.and_then(|cluster| cluster.proxy_listen),
        ),
    ];
    for (audience, whom, listen, proxy_listen) in others {
        if let Some(proxy_listen) = proxy_listen {
            let listener = tokio::net::TcpListener::bind(proxy_listen).await?;
            eprintln!("goose-sandbox-router proxying for {whom} on {proxy_listen}");
            tokio::spawn(proxy::serve(listener, router.clone(), audience));
        }
        if let Some(listen) = listen {
            let listener = tokio::net::TcpListener::bind(listen).await?;
            eprintln!("goose-sandbox-router listening for {whom} on {listen}");
            let app = app(router.clone(), audience);
            tokio::spawn(async move {
                let service = app.into_make_service_with_connect_info::<SocketAddr>();
                if let Err(error) = axum::serve(listener, service).await {
                    eprintln!("goose-sandbox-router: listener for {whom}: {error}");
                }
            });
        }
    }
    let app = app(router, Audience::Sandbox);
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

mod pods;
mod proxy;
mod sign;
mod ssh;
use proxy::Authority;

#[cfg(test)]
mod tests;
