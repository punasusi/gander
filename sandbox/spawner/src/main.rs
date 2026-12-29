//! Starts sandbox pods on behalf of a parent goose.
//!
//! The parent runs model-directed commands, so it is given no rights in the cluster. It
//! asks this service instead, and can ask only for what is listed here: a sandbox from
//! the one template below, its workspace in and out, its agent's input and output, and
//! its removal. It cannot choose an image, a command, limits, or anything else about the
//! pod, and it can name only sandboxes whose random id it was given.
//!
//! Each start is logged with the sandbox's id and address. The router logs the address a
//! request came from, so the two logs together say which sandbox sent what.
//!
//! One connection carries one request: a line of JSON, answered by a line of JSON, with
//! raw bytes after either where the request calls for them.
//!
//!   {"op":"create","workspace_bytes":N} + N bytes of tar  ->  {"ok":true,"id":"..."}
//!   {"op":"attach","id":"..."}  ->  {"ok":true} + the agent's output; input follows the request
//!   {"op":"get","id":"..."}     ->  {"ok":true} + the workspace as tar
//!   {"op":"delete","id":"..."}  ->  {"ok":true}

use std::net::{IpAddr, SocketAddr};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;

const MAX_REQUEST_LINE: u64 = 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const NOTHING_SENT: &str = "nothing sent";

struct Settings {
    listen: SocketAddr,
    namespace: String,
    image: String,
    cpu: String,
    memory: String,
    workspace_size: String,
    deadline_seconds: u64,
    router_namespace: String,
    router_service: String,
    max_workspace_bytes: u64,
    /// The one node sandboxes run on, whatever its taints. Empty: any node.
    node: String,
    /// A volume claim in the sandboxes' namespace that every sandbox gets read-only at
    /// /cache. Empty: none.
    cache_claim: String,
    /// Extra arguments for every kubectl call, such as a kubeconfig outside a cluster.
    kubectl_args: Vec<String>,
}

fn setting(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_string())
}

impl Settings {
    fn from_env() -> Result<Self, String> {
        let number = |name: &str, default: &str| {
            setting(name, default)
                .parse::<u64>()
                .map_err(|_| format!("{name} must be a number"))
        };
        Ok(Self {
            listen: setting("GOOSE_SPAWNER_LISTEN", "0.0.0.0:8090")
                .parse()
                .map_err(|_| "GOOSE_SPAWNER_LISTEN must be an address".to_string())?,
            namespace: setting("GOOSE_SPAWNER_NAMESPACE", "goose-sandbox"),
            image: setting("GOOSE_SPAWNER_IMAGE", "goose-sandbox-claude:latest"),
            cpu: setting("GOOSE_SPAWNER_CPU", "2"),
            memory: setting("GOOSE_SPAWNER_MEMORY", "4Gi"),
            workspace_size: setting("GOOSE_SPAWNER_WORKSPACE_SIZE", "2Gi"),
            deadline_seconds: number("GOOSE_SPAWNER_DEADLINE", "14400")?,
            router_namespace: setting("GOOSE_SPAWNER_ROUTER_NAMESPACE", "goose-router"),
            router_service: setting("GOOSE_SPAWNER_ROUTER_SERVICE", "goose-router"),
            max_workspace_bytes: number("GOOSE_SPAWNER_MAX_WORKSPACE_BYTES", "1073741824")?,
            node: setting("GOOSE_SPAWNER_NODE", ""),
            cache_claim: setting("GOOSE_SPAWNER_CACHE_CLAIM", ""),
            kubectl_args: setting("GOOSE_SPAWNER_KUBECTL_ARGS", "")
                .split_whitespace()
                .map(str::to_string)
                .collect(),
        })
    }

    fn kubectl(&self, namespace: &str) -> Command {
        let mut command = Command::new("kubectl");
        command
            .args(&self.kubectl_args)
            .arg("--namespace")
            .arg(namespace)
            .kill_on_drop(true);
        command
    }

    fn in_sandboxes(&self) -> Command {
        self.kubectl(&self.namespace)
    }
}

#[derive(Debug, Deserialize, PartialEq)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
enum Request {
    Create { workspace_bytes: u64 },
    Attach { id: String },
    Get { id: String },
    Delete { id: String },
}

impl Request {
    fn name(&self) -> &'static str {
        match self {
            Request::Create { .. } => "create",
            Request::Attach { .. } => "attach",
            Request::Get { .. } => "get",
            Request::Delete { .. } => "delete",
        }
    }

    fn id(&self) -> Option<&str> {
        match self {
            Request::Create { .. } => None,
            Request::Attach { id } | Request::Get { id } | Request::Delete { id } => Some(id),
        }
    }
}

fn parse(line: &str) -> Result<Request, String> {
    let request: Request =
        serde_json::from_str(line.trim_end()).map_err(|_| "not a request".to_string())?;
    if let Some(id) = request.id() {
        // Only an id this service made: it goes into a pod name and onto a command line.
        let canonical = uuid::Uuid::parse_str(id)
            .map(|uuid| uuid.hyphenated().to_string())
            .map_err(|_| "not a sandbox id".to_string())?;
        if canonical != id {
            return Err("not a sandbox id".to_string());
        }
    }
    Ok(request)
}

fn pod_name(id: &str) -> String {
    format!("goose-sandbox-{id}")
}

/// The one kind of pod this service starts. Nothing in it comes from the request.
/// What a sandbox reserves of its memory limit: 1Gi, or all of a limit that is less.
fn reserved_memory(limit: &str) -> &str {
    let under_a_gibibyte = match limit.strip_suffix("Mi") {
        Some(mebibytes) => mebibytes.parse::<u64>().is_ok_and(|amount| amount < 1024),
        None => ["Ki", "M", "K", "k"]
            .iter()
            .any(|unit| limit.ends_with(unit)),
    };
    if under_a_gibibyte {
        limit
    } else {
        "1Gi"
    }
}

fn pod(settings: &Settings, id: &str, router: IpAddr) -> serde_json::Value {
    let routes = format!("http://{router}:8080");
    let proxy = format!("http://{router}:8081");
    let no_proxy = format!("{router},localhost,127.0.0.1");
    // The pod lives as long as its agent: it ends when no agent starts within five
    // minutes, or a minute after the agent is gone, which leaves time to take the
    // workspace out.
    let lifetime = "n=0\n\
        while [ ! -s /tmp/.goose-sandbox-agent ] && [ $n -lt 300 ]; do sleep 1; n=$((n + 1)); done\n\
        while kill -0 \"$(cat /tmp/.goose-sandbox-agent 2>/dev/null)\" 2>/dev/null; do sleep 5; done\n\
        sleep 60\n";
    let mut pod = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": pod_name(id), "labels": {"app": "goose-sandbox"}},
        "spec": {
            "restartPolicy": "Never",
            "activeDeadlineSeconds": settings.deadline_seconds,
            "automountServiceAccountToken": false,
            "enableServiceLinks": false,
            "securityContext": {
                "runAsNonRoot": true,
                "runAsUser": 1000,
                "runAsGroup": 1000,
                "fsGroup": 1000,
                "seccompProfile": {"type": "RuntimeDefault"},
            },
            "containers": [{
                "name": "agent",
                "image": settings.image,
                "imagePullPolicy": "IfNotPresent",
                "command": ["sh", "-c", lifetime],
                "workingDir": "/workspace",
                "env": [
                    {"name": "HOME", "value": "/home/goose"},
                    {"name": "GOOSE_SANDBOX_ROUTER_URL", "value": routes},
                    {"name": "HTTPS_PROXY", "value": proxy},
                    {"name": "https_proxy", "value": proxy},
                    {"name": "NO_PROXY", "value": no_proxy},
                    {"name": "no_proxy", "value": no_proxy},
                    {"name": "ANTHROPIC_BASE_URL", "value": format!("{routes}/anthropic")},
                    {"name": "ANTHROPIC_HOST", "value": format!("{routes}/anthropic")},
                ],
                "securityContext": {
                    "allowPrivilegeEscalation": false,
                    "readOnlyRootFilesystem": true,
                    "capabilities": {"drop": ["ALL"]},
                },
                "resources": {
                    "requests": {"cpu": "250m", "memory": reserved_memory(&settings.memory)},
                    "limits": {
                        "cpu": settings.cpu,
                        "memory": settings.memory,
                        "ephemeral-storage": "12Gi",
                    },
                },
                "volumeMounts": [
                    {"name": "workspace", "mountPath": "/workspace"},
                    {"name": "home", "mountPath": "/home/goose"},
                    {"name": "tmp", "mountPath": "/tmp"},
                ],
            }],
            "volumes": [
                {"name": "workspace", "emptyDir": {"sizeLimit": settings.workspace_size}},
                {"name": "home", "emptyDir": {"sizeLimit": "6Gi"}},
                {"name": "tmp", "emptyDir": {"sizeLimit": "4Gi"}},
            ],
        },
    });
    if !settings.node.is_empty() {
        pod["spec"]["nodeSelector"] = json!({"kubernetes.io/hostname": settings.node});
        pod["spec"]["tolerations"] = json!([{"operator": "Exists"}]);
    }
    if !settings.cache_claim.is_empty() {
        let volume = json!({
            "name": "cache",
            "persistentVolumeClaim": {"claimName": settings.cache_claim, "readOnly": true},
        });
        let mount = json!({"name": "cache", "mountPath": "/cache", "readOnly": true});
        if let Some(volumes) = pod["spec"]["volumes"].as_array_mut() {
            volumes.push(volume);
        }
        if let Some(mounts) = pod["spec"]["containers"][0]["volumeMounts"].as_array_mut() {
            mounts.push(mount);
        }
    }
    pod
}

async fn succeeded(mut command: Command, what: &str) -> Result<(), String> {
    let output = command
        .stdin(Stdio::null())
        .output()
        .await
        .map_err(|error| format!("{what}: {error}"))?;
    if output.status.success() {
        Ok(())
    } else {
        // kubectl's own words stay in this service's log, not in the answer.
        eprintln!("{what}: {}", String::from_utf8_lossy(&output.stderr).trim());
        Err(format!("{what} failed"))
    }
}

async fn router_address(settings: &Settings) -> Result<IpAddr, String> {
    let output = settings
        .kubectl(&settings.router_namespace)
        .args(["get", "service", &settings.router_service])
        .args(["-o", "jsonpath={.spec.clusterIP}"])
        .output()
        .await
        .map_err(|error| format!("finding the router: {error}"))?;
    String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse()
        .map_err(|_| "the router has no address".to_string())
}

async fn delete(settings: &Settings, id: &str) -> Result<(), String> {
    let mut command = settings.in_sandboxes();
    command.args(["delete", "pod", &pod_name(id)]).args([
        "--grace-period=0",
        "--wait=false",
        "--ignore-not-found",
    ]);
    succeeded(command, "deleting the sandbox").await
}

async fn create(
    settings: &Settings,
    workspace_bytes: u64,
    reader: &mut BufReader<OwnedReadHalf>,
) -> Result<String, String> {
    if workspace_bytes > settings.max_workspace_bytes {
        return Err("the workspace is too large".to_string());
    }
    // Pods that ended by themselves, because whoever asked for them was gone.
    for phase in ["Succeeded", "Failed"] {
        let mut sweep = settings.in_sandboxes();
        sweep
            .args(["delete", "pod", "--selector", "app=goose-sandbox"])
            .arg(format!("--field-selector=status.phase={phase}"))
            .arg("--wait=false");
        let _ = succeeded(sweep, "clearing ended sandboxes").await;
    }

    let id = uuid::Uuid::new_v4().hyphenated().to_string();
    let manifest = pod(settings, &id, router_address(settings).await?).to_string();
    let mut child = settings
        .in_sandboxes()
        .args(["create", "-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .map_err(|error| format!("creating the sandbox: {error}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(manifest.as_bytes()).await;
    }
    if !child.wait().await.is_ok_and(|status| status.success()) {
        return Err("creating the sandbox failed".to_string());
    }

    let filled = fill(settings, &id, workspace_bytes, reader).await;
    if filled.is_err() {
        let _ = delete(settings, &id).await;
    }
    filled.map(|()| id)
}

async fn address(settings: &Settings, id: &str) -> Option<String> {
    let output = settings
        .in_sandboxes()
        .args([
            "get",
            "pod",
            &pod_name(id),
            "-o",
            "jsonpath={.status.podIP}",
        ])
        .output()
        .await
        .ok()?;
    let address = String::from_utf8_lossy(&output.stdout).trim().to_string();
    (!address.is_empty()).then_some(address)
}

async fn fill(
    settings: &Settings,
    id: &str,
    workspace_bytes: u64,
    reader: &mut BufReader<OwnedReadHalf>,
) -> Result<(), String> {
    let mut wait = settings.in_sandboxes();
    wait.args(["wait", "--for=condition=Ready", "--timeout=180s"])
        .arg(format!("pod/{}", pod_name(id)));
    succeeded(wait, "waiting for the sandbox").await?;
    if workspace_bytes == 0 {
        return Ok(());
    }
    let mut child = settings
        .in_sandboxes()
        .args(["exec", "-i", &pod_name(id), "--"])
        .args(["tar", "-C", "/workspace", "--no-same-owner", "-xf", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .map_err(|error| format!("filling the workspace: {error}"))?;
    let mut stdin = child.stdin.take().ok_or("filling the workspace failed")?;
    let copied = tokio::io::copy(&mut reader.take(workspace_bytes), &mut stdin).await;
    drop(stdin);
    let unpacked = child.wait().await.is_ok_and(|status| status.success());
    if copied.is_ok_and(|bytes| bytes == workspace_bytes) && unpacked {
        Ok(())
    } else {
        Err("filling the workspace failed".to_string())
    }
}

async fn reply(writer: &mut OwnedWriteHalf, value: serde_json::Value) {
    let _ = writer.write_all(format!("{value}\n").as_bytes()).await;
}

/// The agent's input and output, for as long as both ends stay.
async fn attach(
    settings: &Settings,
    id: &str,
    reader: &mut BufReader<OwnedReadHalf>,
    writer: &mut OwnedWriteHalf,
) -> Result<(), String> {
    let mut child = settings
        .in_sandboxes()
        .args(["exec", "-i", &pod_name(id), "--", "goose-sandbox-entry"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        // What the agent writes to its error output is the sandbox's to choose, and
        // does not belong in this service's log.
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("attaching to the sandbox: {error}"))?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or("attaching to the sandbox failed")?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or("attaching to the sandbox failed")?;
    reply(writer, json!({"ok": true})).await;
    // Whichever side ends first ends the other: dropping the child stops kubectl, which
    // closes the agent's input in the pod.
    tokio::select! {
        _ = tokio::io::copy(reader, &mut stdin) => {}
        _ = tokio::io::copy(&mut stdout, writer) => {}
    }
    Ok(())
}

async fn get(settings: &Settings, id: &str, writer: &mut OwnedWriteHalf) -> Result<(), String> {
    let mut child = settings
        .in_sandboxes()
        .args(["exec", &pod_name(id), "--"])
        .args(["tar", "-C", "/workspace", "-cf", "-", "."])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|error| format!("reading the workspace: {error}"))?;
    let mut stdout = child.stdout.take().ok_or("reading the workspace failed")?;
    reply(writer, json!({"ok": true})).await;
    let _ = tokio::io::copy(&mut stdout, writer).await;
    Ok(())
}

async fn read_request(reader: &mut BufReader<OwnedReadHalf>) -> Result<Request, String> {
    let mut line = Vec::new();
    let read = tokio::time::timeout(
        REQUEST_TIMEOUT,
        (&mut *reader)
            .take(MAX_REQUEST_LINE)
            .read_until(b'\n', &mut line),
    )
    .await;
    if matches!(read, Ok(Ok(0))) {
        return Err(NOTHING_SENT.to_string());
    }
    if !matches!(read, Ok(Ok(_))) || !line.ends_with(b"\n") {
        return Err("not a request".to_string());
    }
    parse(std::str::from_utf8(&line).map_err(|_| "not a request".to_string())?)
}

async fn connection(stream: TcpStream, peer: SocketAddr, settings: Arc<Settings>) {
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);
    let request = read_request(&mut reader).await;
    // A connection that says nothing is the cluster checking that this service is up.
    if request.as_ref().is_err_and(|error| error == NOTHING_SENT) {
        return;
    }
    let (op, id) = match &request {
        Ok(request) => (request.name(), request.id().map(str::to_string)),
        Err(_) => ("invalid", None),
    };
    let mut id = id;
    let mut sandbox_address = None;
    let result = match request {
        Err(error) => Err(error),
        Ok(Request::Create { workspace_bytes }) => {
            let created = create(&settings, workspace_bytes, &mut reader).await;
            if let Ok(created) = &created {
                id = Some(created.clone());
                sandbox_address = address(&settings, created).await;
                reply(&mut writer, json!({"ok": true, "id": created})).await;
            }
            created.map(|_| ())
        }
        Ok(Request::Attach { id }) => attach(&settings, &id, &mut reader, &mut writer).await,
        Ok(Request::Get { id }) => get(&settings, &id, &mut writer).await,
        Ok(Request::Delete { id }) => {
            let deleted = delete(&settings, &id).await;
            if deleted.is_ok() {
                reply(&mut writer, json!({"ok": true})).await;
            }
            deleted
        }
    };
    if let Err(error) = &result {
        reply(&mut writer, json!({"ok": false, "error": error})).await;
    }
    let _ = writer.shutdown().await;
    println!(
        "{}",
        json!({
            "ts": SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()),
            "client": peer.ip().to_string(),
            "op": op,
            "id": id,
            "sandbox_address": sandbox_address,
            "error": result.err(),
        })
    );
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let settings = Arc::new(Settings::from_env()?);
    let listener = TcpListener::bind(settings.listen).await?;
    eprintln!("goose-sandbox-spawner listening on {}", settings.listen);
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                if let Ok((stream, peer)) = accepted {
                    tokio::spawn(connection(stream, peer, settings.clone()));
                }
            }
            _ = term.recv() => return Ok(()),
            _ = tokio::signal::ctrl_c() => return Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0198f2a4-7c1e-4b6f-9a3d-2f5e8c7b6a10";

    #[test]
    fn the_four_requests_are_understood() {
        assert_eq!(
            parse(r#"{"op":"create","workspace_bytes":42}"#),
            Ok(Request::Create {
                workspace_bytes: 42
            })
        );
        let with_id = |op: &str| parse(&format!(r#"{{"op":"{op}","id":"{ID}"}}"#));
        assert_eq!(with_id("attach"), Ok(Request::Attach { id: ID.into() }));
        assert_eq!(with_id("get"), Ok(Request::Get { id: ID.into() }));
        assert_eq!(with_id("delete"), Ok(Request::Delete { id: ID.into() }));
    }

    #[test]
    fn nothing_else_is() {
        for line in [
            "",
            "create",
            r#"{"op":"exec","id":"x"}"#,
            r#"{"op":"create"}"#,
            r#"{"op":"create","workspace_bytes":-1}"#,
            // The pod is not the caller's to describe.
            r#"{"op":"create","workspace_bytes":0,"image":"evil"}"#,
            r#"{"op":"create","workspace_bytes":0,"command":["sh"]}"#,
            r#"{"op":"attach","id":"0198f2a4-7c1e-4b6f-9a3d-2f5e8c7b6a10","command":"sh"}"#,
        ] {
            assert!(parse(line).is_err(), "{line}");
        }
    }

    #[test]
    fn an_id_is_only_ever_one_this_service_could_have_made() {
        for id in [
            "",
            "router",
            "../goose-router",
            "0198F2A4-7C1E-4B6F-9A3D-2F5E8C7B6A10",
            "0198f2a47c1e4b6f9a3d2f5e8c7b6a10",
            "0198f2a4-7c1e-4b6f-9a3d-2f5e8c7b6a10 --namespace=kube-system",
            "{0198f2a4-7c1e-4b6f-9a3d-2f5e8c7b6a10}",
        ] {
            let line = json!({"op": "delete", "id": id}).to_string();
            assert!(parse(&line).is_err(), "{id}");
        }
    }

    #[test]
    fn a_pod_never_reserves_more_memory_than_it_is_allowed() {
        assert_eq!(reserved_memory("4Gi"), "1Gi");
        assert_eq!(reserved_memory("2048Mi"), "1Gi");
        assert_eq!(reserved_memory("600Mi"), "600Mi");
        assert_eq!(reserved_memory("500M"), "500M");
    }

    #[test]
    fn the_pod_goes_to_the_named_node_only_when_one_is_named() {
        let mut settings = Settings::from_env().unwrap();
        let anywhere = pod(&settings, ID, "10.0.0.7".parse().unwrap());
        assert!(anywhere["spec"].get("nodeSelector").is_none());
        settings.node = "worker-2".to_string();
        let pinned = pod(&settings, ID, "10.0.0.7".parse().unwrap());
        assert_eq!(
            pinned["spec"]["nodeSelector"]["kubernetes.io/hostname"],
            "worker-2"
        );
        assert_eq!(pinned["spec"]["tolerations"][0]["operator"], "Exists");
    }

    #[test]
    fn the_pod_reads_the_build_cache_where_there_is_one() {
        let mut settings = Settings::from_env().unwrap();
        let without = pod(&settings, ID, "10.0.0.7".parse().unwrap());
        assert_eq!(without["spec"]["volumes"].as_array().unwrap().len(), 3);
        settings.cache_claim = "build-cache".to_string();
        let with = pod(&settings, ID, "10.0.0.7".parse().unwrap());
        let volume = &with["spec"]["volumes"][3];
        assert_eq!(volume["persistentVolumeClaim"]["claimName"], "build-cache");
        assert_eq!(volume["persistentVolumeClaim"]["readOnly"], true);
        let mount = &with["spec"]["containers"][0]["volumeMounts"][3];
        assert_eq!(mount["mountPath"], "/cache");
        assert_eq!(mount["readOnly"], true);
    }

    #[test]
    fn the_pod_is_locked_down_and_knows_only_the_router() {
        let settings = Settings::from_env().unwrap();
        let pod = pod(&settings, ID, "10.0.0.7".parse().unwrap());
        assert_eq!(pod["metadata"]["name"], format!("goose-sandbox-{ID}"));
        let spec = &pod["spec"];
        assert_eq!(spec["automountServiceAccountToken"], false);
        assert_eq!(spec["securityContext"]["runAsNonRoot"], true);
        assert!(spec.get("serviceAccountName").is_none());
        assert!(spec.get("hostNetwork").is_none());
        let agent = &spec["containers"][0];
        assert_eq!(agent["securityContext"]["readOnlyRootFilesystem"], true);
        assert_eq!(agent["securityContext"]["allowPrivilegeEscalation"], false);
        assert_eq!(agent["resources"]["limits"]["memory"], "4Gi");
        let env = agent["env"].as_array().unwrap();
        let value = |name: &str| {
            env.iter().find(|entry| entry["name"] == name).unwrap()["value"]
                .as_str()
                .unwrap()
                .to_string()
        };
        assert_eq!(
            value("ANTHROPIC_BASE_URL"),
            "http://10.0.0.7:8080/anthropic"
        );
        assert_eq!(value("HTTPS_PROXY"), "http://10.0.0.7:8081");
        assert!(value("NO_PROXY").starts_with("10.0.0.7,"));
        // Every volume is scratch space with a size limit; nothing of the node is mounted.
        for volume in spec["volumes"].as_array().unwrap() {
            assert!(volume["emptyDir"]["sizeLimit"].is_string());
        }
    }
}
