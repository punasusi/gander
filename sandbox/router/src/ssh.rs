//! Commands on other machines over SSH, for sandboxes that hold no key.
//!
//! A sandbox posts a command to `/ssh/<name>`. The name is one of the machines its pod
//! was given when it was made, as the annotation `goose/ssh-hosts`, so a sandbox cannot
//! name a machine of its own choosing. The router makes the connection itself, with a
//! key only it can read, and answers with what the command printed and how it ended.
//!
//! Where a machine is reached from is the router's to decide, by its address: directly,
//! through the jump host, or not at all. The jump host only carries the connection: it
//! is shown a key of its own and never the one the machines know, and the machine's own
//! host key is checked end to end. A machine's host key is trusted when first seen and
//! must stay the same after that; the jump host's is given beforehand.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::process::Stdio;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::Request;
use axum::http::{Method, StatusCode};
use axum::response::Response;
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::pods;

pub const HOSTS_ANNOTATION: &str = "goose/ssh-hosts";
const MAX_COMMAND: usize = 64 * 1024;
const MAX_OUTPUT: usize = 1024 * 1024;
const MAX_LOGGED_COMMAND: usize = 4096;
const USUAL_SECONDS: u64 = 120;
const MAX_SECONDS: u64 = 900;
const CONNECT_SECONDS: u64 = 15;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ssh {
    /// Only pods that one of these describes may ask. Needs `[cluster]`.
    callers: Vec<pods::Caller>,
    /// The private key the machines know. It is never shown to the jump host.
    key_file: String,
    /// Tried in this order; the one a machine took is tried first from then on.
    logins: Vec<String>,
    /// Machines at these addresses are reached directly.
    #[serde(default)]
    direct: Vec<Range>,
    jump: Option<Jump>,
    /// Where the host keys of machines are written as they are first seen. The router
    /// must be able to write it.
    pins_file: String,
    /// What `pins_file` starts as, when it does not exist yet.
    pins_from: Option<String>,
    /// The Secret value `pins_from` is mounted from: host keys are written there as
    /// well, so a restarted router still knows the machines it has seen.
    keep_pins_in: Option<crate::Kept>,
    #[serde(default = "ssh_program")]
    program: String,
    #[serde(skip)]
    took: Mutex<HashMap<Ipv4Addr, String>>,
    #[serde(skip)]
    kept_pins: Mutex<String>,
}

fn ssh_program() -> String {
    "ssh".into()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Jump {
    host: String,
    #[serde(default = "ssh_port")]
    port: u16,
    login: String,
    /// The key the jump host knows, and nothing else does.
    key_file: String,
    /// The jump host's own host key, as a `known_hosts` file.
    known_hosts_file: String,
    /// Machines at these addresses are reached through the jump host.
    ranges: Vec<Range>,
}

fn ssh_port() -> u16 {
    22
}

/// A range of addresses, written `10.0.0.0/16`.
#[derive(Deserialize, Debug, PartialEq, Clone, Copy)]
#[serde(try_from = "String")]
pub struct Range {
    network: u32,
    mask: u32,
}

impl TryFrom<String> for Range {
    type Error = String;

    fn try_from(written: String) -> Result<Self, String> {
        let bad = || format!("'{written}' is not a range of addresses such as 10.0.0.0/16");
        let (address, bits) = written.split_once('/').ok_or_else(bad)?;
        let address: Ipv4Addr = address.parse().map_err(|_| bad())?;
        let bits: u32 = bits
            .parse()
            .ok()
            .filter(|bits| *bits <= 32)
            .ok_or_else(bad)?;
        let mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0);
        Ok(Self {
            network: u32::from(address) & mask,
            mask,
        })
    }
}

impl Range {
    fn holds(&self, address: Ipv4Addr) -> bool {
        u32::from(address) & self.mask == self.network
    }
}

#[derive(Debug, PartialEq, Clone, Copy)]
enum Way {
    Direct,
    Jump,
}

impl Way {
    fn name(self) -> &'static str {
        match self {
            Way::Direct => "direct",
            Way::Jump => "jump",
        }
    }
}

/// Why no command ran, in the words the sandbox's `fleet-ssh` prints.
#[derive(Debug, PartialEq)]
enum Failure {
    NotAllowed,
    NoLogin,
    Unreachable,
    KeyChanged,
    TimedOut(u64),
}

impl Failure {
    fn text(&self) -> String {
        match self {
            Failure::NotAllowed => "host not allowed".into(),
            Failure::NoLogin => "no login works".into(),
            Failure::Unreachable => "unreachable".into(),
            Failure::KeyChanged => "host key changed".into(),
            Failure::TimedOut(seconds) => format!("timed out after {seconds}s"),
        }
    }
}

/// The machines a pod was given, as its annotation has them: `name=address,name=address`.
/// Anything not written that way is left out.
pub fn hosts(annotation: &str) -> Vec<(&str, Ipv4Addr)> {
    annotation
        .split(',')
        .filter_map(|pair| {
            let (name, address) = pair.split_once('=')?;
            Some((name, address.parse().ok()?))
        })
        .collect()
}

/// What `ssh` itself said went wrong, when it ended with its own 255. `None` means the
/// command on the machine is what ended that way.
fn failure(stderr: &str, login: &str, address: Ipv4Addr) -> Option<Failure> {
    if stderr.contains("HOST IDENTIFICATION HAS CHANGED")
        || stderr.contains("Host key verification failed")
    {
        return Some(Failure::KeyChanged);
    }
    if stderr.contains(&format!("{login}@{address}: Permission denied")) {
        return Some(Failure::NoLogin);
    }
    const NO_CONNECTION: &[&str] = &[
        "Connection timed out",
        "Connection refused",
        "Connection closed by",
        "Connection reset by",
        "No route to host",
        "Network is unreachable",
        "kex_exchange_identification",
        "Permission denied",
        "open failed",
        "forwarding failed",
        "Could not resolve",
    ];
    NO_CONNECTION
        .iter()
        .any(|said| stderr.contains(said))
        .then_some(Failure::Unreachable)
}

struct Ran {
    exit: i32,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    cut: bool,
    timed_out: bool,
}

async fn capped(mut from: impl AsyncRead + Unpin) -> (Vec<u8>, bool) {
    let mut kept = Vec::new();
    let mut cut = false;
    let mut read = [0u8; 8192];
    while let Ok(count) = from.read(&mut read).await {
        if count == 0 {
            break;
        }
        let room = MAX_OUTPUT - kept.len();
        cut |= count > room;
        kept.extend_from_slice(&read[..count.min(room)]);
    }
    (kept, cut)
}

fn is_plain(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('-')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/._-@:".contains(&byte))
}

impl Ssh {
    /// Checks what was configured and puts the host keys seen before in place.
    pub fn prepare(&self) -> Result<(), String> {
        if self.callers.is_empty() {
            return Err("[ssh]: callers must name who may ask".into());
        }
        if self.logins.is_empty() {
            return Err("[ssh]: logins must name at least one".into());
        }
        let mut values = vec![&self.key_file, &self.pins_file, &self.program];
        values.extend(&self.logins);
        if let Some(jump) = &self.jump {
            values.extend([
                &jump.host,
                &jump.login,
                &jump.key_file,
                &jump.known_hosts_file,
            ]);
        }
        if let Some(value) = values.into_iter().find(|value| !is_plain(value)) {
            return Err(format!("[ssh]: '{value}' must be a plain name or path"));
        }
        if !std::path::Path::new(&self.pins_file).exists() {
            let seen = match &self.pins_from {
                Some(file) => std::fs::read_to_string(file).unwrap_or_default(),
                None => String::new(),
            };
            std::fs::write(&self.pins_file, &seen)
                .map_err(|error| format!("[ssh]: pins_file {}: {error}", self.pins_file))?;
            *self.kept_pins.lock().unwrap_or_else(|p| p.into_inner()) = seen;
        }
        Ok(())
    }

    fn way(&self, address: Ipv4Addr) -> Option<Way> {
        if self.direct.iter().any(|range| range.holds(address)) {
            return Some(Way::Direct);
        }
        self.jump
            .as_ref()
            .filter(|jump| jump.ranges.iter().any(|range| range.holds(address)))
            .map(|_| Way::Jump)
    }

    fn arguments(&self, login: &str, address: Ipv4Addr, way: Way, command: &str) -> Vec<String> {
        let mut arguments: Vec<String> = ["-F", "/dev/null", "-n", "-T", "-i", &self.key_file]
            .map(str::to_string)
            .into();
        let mut option = |option: String| arguments.extend(["-o".to_string(), option]);
        option("IdentitiesOnly=yes".into());
        option("BatchMode=yes".into());
        option("LogLevel=ERROR".into());
        option(format!("ConnectTimeout={CONNECT_SECONDS}"));
        option("StrictHostKeyChecking=accept-new".into());
        option("HashKnownHosts=no".into());
        option(format!("UserKnownHostsFile={}", self.pins_file));
        option("GlobalKnownHostsFile=/dev/null".into());
        if let (Way::Jump, Some(jump)) = (way, &self.jump) {
            option(format!(
                "ProxyCommand={} -F /dev/null -i {} -o IdentitiesOnly=yes -o BatchMode=yes \
                 -o LogLevel=ERROR -o ConnectTimeout={CONNECT_SECONDS} \
                 -o StrictHostKeyChecking=yes -o UserKnownHostsFile={} \
                 -o GlobalKnownHostsFile=/dev/null -p {} -W %h:%p {}@{}",
                self.program,
                jump.key_file,
                jump.known_hosts_file,
                jump.port,
                jump.login,
                jump.host
            ));
        }
        // After `--` nothing is an option, whatever the command starts with.
        arguments.extend([format!("{login}@{address}"), "--".into(), command.into()]);
        arguments
    }

    async fn run(
        &self,
        login: &str,
        address: Ipv4Addr,
        way: Way,
        command: &str,
        seconds: u64,
    ) -> std::io::Result<Ran> {
        let started = Instant::now();
        // `timeout` ends ssh the gentle way first, so it takes its connection through
        // the jump host down with it.
        let mut child = tokio::process::Command::new("timeout")
            .args(["--signal=TERM", &seconds.to_string()])
            .arg(&self.program)
            .args(self.arguments(login, address, way, command))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let stdout = child.stdout.take().expect("piped");
        let stderr = child.stderr.take().expect("piped");
        let all = async { tokio::join!(capped(stdout), capped(stderr), child.wait()) };
        let ((stdout, cut_out), (stderr, cut_err), status) =
            tokio::time::timeout(Duration::from_secs(seconds + 30), all)
                .await
                .map_err(|_| std::io::Error::other("the command did not end"))?;
        let exit = status?.code().unwrap_or(137);
        Ok(Ran {
            timed_out: matches!(exit, 124 | 137) && started.elapsed().as_secs() >= seconds,
            exit,
            stdout,
            stderr,
            cut: cut_out || cut_err,
        })
    }

    /// Runs the command with the first login the machine takes.
    async fn reach(
        &self,
        address: Ipv4Addr,
        way: Way,
        command: &str,
        seconds: u64,
    ) -> (Result<Ran, Failure>, Option<String>) {
        let took = |ssh: &Self| {
            ssh.took
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .get(&address)
                .cloned()
        };
        let mut logins: Vec<&String> = self.logins.iter().collect();
        if let Some(first) = took(self) {
            logins.sort_by_key(|login| **login != first);
        }
        for login in logins {
            let ran = match self.run(login, address, way, command, seconds).await {
                Ok(ran) => ran,
                Err(error) => {
                    eprintln!(
                        "{}",
                        serde_json::json!({"ssh": "run", "error": error.to_string()})
                    );
                    return (Err(Failure::Unreachable), None);
                }
            };
            if ran.timed_out {
                return (Err(Failure::TimedOut(seconds)), Some(login.clone()));
            }
            if ran.exit == 255 {
                match failure(&String::from_utf8_lossy(&ran.stderr), login, address) {
                    Some(Failure::NoLogin) => continue,
                    Some(failure) => {
                        let said = String::from_utf8_lossy(&ran.stderr);
                        eprintln!(
                            "{}",
                            serde_json::json!({
                                "ssh": address.to_string(),
                                "error": said.lines().last().unwrap_or_default(),
                            })
                        );
                        return (Err(failure), Some(login.clone()));
                    }
                    None => {}
                }
            }
            self.took
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .insert(address, login.clone());
            return (Ok(ran), Some(login.clone()));
        }
        (Err(Failure::NoLogin), None)
    }

    async fn keep_pins(&self, pods: &pods::Pods) {
        let Some(kept) = &self.keep_pins_in else {
            return;
        };
        let Ok(pins) = std::fs::read_to_string(&self.pins_file) else {
            return;
        };
        let unchanged = *self.kept_pins.lock().unwrap_or_else(|p| p.into_inner()) == pins;
        if unchanged {
            return;
        }
        match pods
            .keep(&kept.namespace, &kept.secret, &kept.key, &pins)
            .await
        {
            Ok(()) => *self.kept_pins.lock().unwrap_or_else(|p| p.into_inner()) = pins,
            Err(error) => eprintln!("{}", serde_json::json!({"ssh": "pins", "error": error})),
        }
    }

    pub async fn answer(&self, pods: &pods::Pods, peer: SocketAddr, request: Request) -> Response {
        let path = request.uri().path().to_string();
        let refused = |status: StatusCode, reason: &str| {
            println!(
                "{}",
                serde_json::json!({
                    "ts": now(),
                    "client": peer.ip().to_string(),
                    "path": path,
                    "route": "ssh",
                    "status": status.as_u16(),
                    "refused": reason,
                })
            );
            crate::refused_response(status, reason)
        };
        let Some(pod) = pods.at(peer.ip()).await else {
            return refused(StatusCode::FORBIDDEN, "ssh is not for this caller");
        };
        if !self.callers.iter().any(|caller| caller.matches(&pod)) {
            return refused(StatusCode::FORBIDDEN, "ssh is not for this caller");
        }
        if request.method() != Method::POST {
            return refused(StatusCode::METHOD_NOT_ALLOWED, "a command is posted");
        }
        let name = path.trim_start_matches("/ssh/").to_string();
        let seconds = request
            .uri()
            .query()
            .and_then(|query| query.strip_prefix("timeout="))
            .map_or(Some(USUAL_SECONDS), |seconds| seconds.parse().ok())
            .filter(|seconds| (1..=MAX_SECONDS).contains(seconds));
        let Some(seconds) = seconds else {
            return refused(StatusCode::BAD_REQUEST, "timeout is 1 to 900 seconds");
        };
        let body = axum::body::to_bytes(request.into_body(), MAX_COMMAND).await;
        let command = body
            .ok()
            .and_then(|body| String::from_utf8(body.into()).ok());
        let command =
            command.filter(|command| !command.trim().is_empty() && !command.contains('\0'));
        let Some(command) = command else {
            return refused(
                StatusCode::BAD_REQUEST,
                "the command is not text of up to 64 KB",
            );
        };

        let given = pod.annotations.get(HOSTS_ANNOTATION).map(String::as_str);
        let address = hosts(given.unwrap_or_default())
            .into_iter()
            .find(|(given, _)| *given == name)
            .map(|(_, address)| address);
        let way = address.and_then(|address| self.way(address));
        let started = Instant::now();
        let (ran, login) = match (address, way) {
            (Some(address), Some(way)) => self.reach(address, way, &command, seconds).await,
            _ => (Err(Failure::NotAllowed), None),
        };
        self.keep_pins(pods).await;

        let mut logged: String = command.chars().take(MAX_LOGGED_COMMAND).collect();
        if logged.len() < command.len() {
            logged.push('…');
        }
        println!(
            "{}",
            serde_json::json!({
                "ts": now(),
                "client": peer.ip().to_string(),
                "caller": format!("{}/{}", pod.namespace, pod.name),
                "job": pod.labels.get("goose/job"),
                "route": "ssh",
                "host": name,
                "address": address.map(|address| address.to_string()),
                "via": way.map(Way::name),
                "login": login,
                "command": logged,
                "exit": ran.as_ref().ok().map(|ran| ran.exit),
                "refused": ran.as_ref().err().map(Failure::text),
                "seconds": started.elapsed().as_secs(),
            })
        );

        let response = Response::builder().header("content-type", "application/octet-stream");
        match ran {
            Ok(ran) => {
                let stdout_bytes = ran.stdout.len();
                let mut printed = ran.stdout;
                printed.extend(ran.stderr);
                response
                    .header("x-fleet-ssh-exit", ran.exit)
                    .header("x-fleet-ssh-stdout", stdout_bytes)
                    .header("x-fleet-ssh-cut", if ran.cut { "1" } else { "0" })
                    .body(Body::from(printed))
            }
            Err(failure) => response
                .header("x-fleet-ssh-error", failure.text())
                .body(Body::empty()),
        }
        .expect("plain headers")
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn configured(more: &str) -> Ssh {
        toml::from_str(&format!(
            r#"
            callers = [{{ namespace = "work" }}]
            key_file = "/keys/machines"
            logins = ["first", "second"]
            direct = ["100.64.0.0/10"]
            pins_file = "/tmp/pins"
            {more}
            [jump]
            host = "jump.example"
            login = "carrier"
            key_file = "/keys/jump"
            known_hosts_file = "/keys/jump_known_hosts"
            ranges = ["10.0.0.0/16"]
            "#
        ))
        .unwrap()
    }

    #[test]
    fn where_a_machine_is_reached_from_is_decided_by_its_address() {
        let ssh = configured("");
        assert_eq!(ssh.way("100.64.3.4".parse().unwrap()), Some(Way::Direct));
        assert_eq!(
            ssh.way("100.127.255.255".parse().unwrap()),
            Some(Way::Direct)
        );
        assert_eq!(ssh.way("10.0.255.165".parse().unwrap()), Some(Way::Jump));
        assert_eq!(ssh.way("10.1.0.1".parse().unwrap()), None);
        assert_eq!(ssh.way("100.128.0.1".parse().unwrap()), None);
        assert_eq!(ssh.way("192.0.2.7".parse().unwrap()), None);
    }

    #[test]
    fn a_range_is_an_address_and_a_count_of_bits() {
        assert!(Range::try_from("10.0.0.0/16".to_string()).is_ok());
        let all = Range::try_from("0.0.0.0/0".to_string()).unwrap();
        assert!(all.holds("203.0.113.9".parse().unwrap()));
        let one = Range::try_from("192.0.2.7/32".to_string()).unwrap();
        assert!(one.holds("192.0.2.7".parse().unwrap()));
        assert!(!one.holds("192.0.2.8".parse().unwrap()));
        for bad in ["10.0.0.0", "10.0.0.0/33", "ten/8", "10.0.0.0/-1", "::1/128"] {
            assert!(Range::try_from(bad.to_string()).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_machines_of_a_pod_are_read_from_its_annotation() {
        assert_eq!(
            hosts("web-1=10.0.0.5,db=100.64.0.9"),
            vec![
                ("web-1", "10.0.0.5".parse().unwrap()),
                ("db", "100.64.0.9".parse().unwrap())
            ]
        );
        assert_eq!(hosts(""), vec![]);
        assert_eq!(hosts("web=example.com,lonely,x=10.0.0.999"), vec![]);
    }

    #[test]
    fn the_jump_host_is_shown_its_own_key_and_the_machine_the_other() {
        let ssh = configured("");
        let address = "10.0.0.5".parse().unwrap();
        let through = ssh.arguments("first", address, Way::Jump, "uptime");
        let proxy = through
            .iter()
            .find(|argument| argument.starts_with("ProxyCommand="))
            .expect("goes through the jump host");
        assert!(proxy.contains("-i /keys/jump "));
        assert!(!proxy.contains("/keys/machines"));
        assert!(proxy.contains("StrictHostKeyChecking=yes"));
        assert!(proxy.contains("UserKnownHostsFile=/keys/jump_known_hosts"));
        assert!(proxy.ends_with("-p 22 -W %h:%p carrier@jump.example"));
        let key = through
            .iter()
            .position(|argument| argument == "-i")
            .unwrap();
        assert_eq!(through[key + 1], "/keys/machines");

        let direct = ssh.arguments("first", address, Way::Direct, "uptime");
        assert!(!direct
            .iter()
            .any(|argument| argument.contains("ProxyCommand")));
    }

    #[test]
    fn a_command_is_never_read_as_an_option() {
        let ssh = configured("");
        let address = "10.0.0.5".parse().unwrap();
        let arguments = ssh.arguments("first", address, Way::Direct, "-oProxyCommand=id");
        let count = arguments.len();
        assert_eq!(
            arguments[count - 3..],
            ["first@10.0.0.5", "--", "-oProxyCommand=id"]
        );
    }

    #[test]
    fn what_ssh_says_is_told_apart_from_what_the_command_did() {
        let address: Ipv4Addr = "10.0.0.5".parse().unwrap();
        let said = |stderr: &str| failure(stderr, "first", address);
        assert_eq!(
            said("first@10.0.0.5: Permission denied (publickey)."),
            Some(Failure::NoLogin)
        );
        // The jump host turning its key down is not the machine turning a login down.
        assert_eq!(
            said("carrier@jump.example: Permission denied (publickey).\nConnection closed by UNKNOWN port 65535"),
            Some(Failure::Unreachable)
        );
        assert_eq!(
            said("ssh: connect to host 10.0.0.5 port 22: Connection timed out"),
            Some(Failure::Unreachable)
        );
        assert_eq!(
            said("channel 0: open failed: administratively prohibited: open failed\nstdio forwarding failed"),
            Some(Failure::Unreachable)
        );
        assert_eq!(
            said("@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @\nHost key verification failed."),
            Some(Failure::KeyChanged)
        );
        assert_eq!(said("make: *** [all] Error 255"), None);
        assert_eq!(said(""), None);
    }

    #[test]
    fn configured_values_that_could_be_read_as_more_than_a_name_are_refused() {
        assert!(configured("").prepare().is_ok() || !std::path::Path::new("/tmp").exists());
        let odd = configured(r#"program = "ssh -oProxyCommand=id""#);
        assert!(odd.prepare().is_err());
        let dashed: Ssh = toml::from_str(
            r#"
            callers = [{ namespace = "work" }]
            key_file = "/keys/machines"
            logins = ["-oProxyCommand=id"]
            pins_file = "/tmp/pins"
            "#,
        )
        .unwrap();
        assert!(dashed.prepare().is_err());
    }
}
