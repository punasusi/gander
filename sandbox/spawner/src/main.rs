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
    /// The node sandboxes run on while it has room; they may run on any other. Only
    /// read when `node` is empty.
    preferred_node: String,
    /// A volume claim in the sandboxes' namespace that every sandbox gets read-only at
    /// /cache. Empty: none.
    cache_claim: String,
    /// The router's route to the model that sandboxes use unless they are let onto the
    /// subscription. Empty: every sandbox uses the subscription route, `anthropic`.
    gateway_route: String,
    /// Jobs whose sandboxes may use the subscription, by name; `*` is every job.
    subscription_jobs: Vec<String>,
    /// Jobs whose sandboxes may reach hosts the router has no route for.
    open_jobs: Vec<String>,
    /// The claim holding the code the parent works from, and the jobs whose sandboxes
    /// may read all of it, at /code.
    code_claim: String,
    code_jobs: Vec<String>,
    /// Where runners on named machines dial in, and where their work is approved.
    /// Without both, nothing runs on a host.
    hosts_listen: Option<SocketAddr>,
    approvals_listen: Option<SocketAddr>,
    /// The machines work may run on, as `host=token-file` pairs.
    hosts: Vec<String>,
    /// Jobs that may ask to run on a host, by name; `*` is every job.
    host_jobs: Vec<String>,
    /// How long work for a host waits to be approved.
    approval_wait_seconds: u64,
    /// Tool servers a sandbox may be given, each a route of the router, with the jobs
    /// that may have it: `route=job|job` pairs, `*` for every job.
    tools: Vec<(String, Vec<String>)>,
    /// Jobs whose sandboxes may be given machines to reach over SSH, through the router.
    ssh_jobs: Vec<String>,
    /// The model each tier stands for, as `tier=model` pairs. A tier that is not listed
    /// cannot be asked for; with none listed the agent picks its own model.
    models: Vec<(String, String)>,
    /// Extra arguments for every kubectl call, such as a kubeconfig outside a cluster.
    kubectl_args: Vec<String>,
}

fn setting(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_string())
}

fn listed(name: &str) -> Vec<String> {
    setting(name, "")
        .split([',', ' '])
        .filter(|item| !item.is_empty())
        .map(str::to_string)
        .collect()
}

/// What a sandbox is asked to be, beyond the fixed template: all of it is checked against
/// what this service is set to allow.
#[derive(Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Wanted {
    /// The job the sandbox works for, which decides what it may ask for here.
    #[serde(default)]
    job: String,
    /// One of the tiers this service knows. Empty: `standard`.
    #[serde(default)]
    model: String,
    /// Use the subscription and not the gateway.
    #[serde(default)]
    subscription: bool,
    /// Reach hosts the router has no route for.
    #[serde(default)]
    open: bool,
    /// Read the code volume, beside the workspace.
    #[serde(default)]
    code: bool,
    /// Tool servers to have, by the name of their route.
    #[serde(default)]
    tools: Vec<String>,
    /// Machines to reach over SSH through the router: up to five `name=address` pairs.
    #[serde(default)]
    ssh_hosts: Vec<String>,
    /// Run on this machine and not in a sandbox.
    #[serde(default)]
    host: String,
    /// A name the caller gives its request, shown to whoever approves work on a host so
    /// they can tell this request from another of the same job.
    #[serde(default)]
    request: String,
}

/// A sandbox as this service will make it.
#[derive(Debug, PartialEq)]
struct Granted {
    job: String,
    /// Tier and model.
    model: Option<(String, String)>,
    small_model: Option<String>,
    subscription: bool,
    open: bool,
    code: bool,
    tools: Vec<String>,
    ssh_hosts: Vec<String>,
    /// Not a sandbox at all: the named machine.
    host: Option<String>,
}

impl Settings {
    fn grant(&self, wanted: &Wanted) -> Result<Granted, String> {
        let plain = |text: &str| {
            text.len() <= 63
                && text
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
                && !text.starts_with(['-', '_', '.'])
                && !text.ends_with(['-', '_', '.'])
        };
        if !plain(&wanted.job) {
            return Err("the job's name must be letters, digits, '-', '_' and '.'".into());
        }
        let may = |jobs: &[String]| {
            jobs.iter()
                .any(|job| job == "*" || (!wanted.job.is_empty() && *job == wanted.job))
        };
        // Without a gateway route the subscription is all there is.
        let subscription = wanted.subscription || self.gateway_route.is_empty();
        if wanted.subscription && !may(&self.subscription_jobs) {
            return Err("this job may not use the subscription".into());
        }
        if wanted.open && !may(&self.open_jobs) {
            return Err("this job may not run with open network access".into());
        }
        if wanted.code && (self.code_claim.is_empty() || !may(&self.code_jobs)) {
            return Err("this job may not read the code volume".into());
        }
        let host = match wanted.host.as_str() {
            "" => None,
            host => {
                let known = self
                    .hosts
                    .iter()
                    .any(|pair| pair.split_once('=').is_some_and(|(name, _)| name == host));
                if !known || !may(&self.host_jobs) {
                    return Err(format!("this job may not run on the host '{host}'"));
                }
                Some(host.to_string())
            }
        };
        for tool in &wanted.tools {
            let jobs = self.tools.iter().find(|(route, _)| route == tool);
            if !jobs.is_some_and(|(_, jobs)| may(jobs)) {
                return Err(format!("this job may not have the tools of '{tool}'"));
            }
        }
        if !wanted.ssh_hosts.is_empty() {
            if !may(&self.ssh_jobs) || host.is_some() {
                return Err("this job may not reach machines over SSH".into());
            }
            fn named(pair: &str) -> Option<&str> {
                let (name, address) = pair.split_once('=')?;
                let plain = !name.is_empty()
                    && name.len() <= 63
                    && !name.starts_with('-')
                    && name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.');
                (plain && address.parse::<std::net::Ipv4Addr>().is_ok()).then_some(name)
            }
            let names: Option<Vec<&str>> =
                wanted.ssh_hosts.iter().map(|pair| named(pair)).collect();
            let distinct = names.as_ref().is_some_and(|names| {
                names.iter().collect::<std::collections::HashSet<_>>().len() == names.len()
            });
            if wanted.ssh_hosts.len() > 5 || !distinct {
                return Err(
                    "machines to reach over SSH are one to five name=address pairs, each \
                     name once and each address a plain IPv4 one"
                        .into(),
                );
            }
        }
        let model_of = |tier: &str| {
            self.models
                .iter()
                .find(|(name, _)| name == tier)
                .map(|(_, model)| model.clone())
        };
        let tier = if wanted.model.is_empty() {
            "standard"
        } else {
            &wanted.model
        };
        let model = match model_of(tier) {
            Some(model) => Some((tier.to_string(), model)),
            None if wanted.model.is_empty() => None,
            None => return Err(format!("no model is set for the tier '{tier}'")),
        };
        Ok(Granted {
            job: wanted.job.clone(),
            model,
            small_model: model_of("small"),
            subscription,
            open: wanted.open,
            code: wanted.code,
            tools: wanted.tools.clone(),
            ssh_hosts: wanted.ssh_hosts.clone(),
            host,
        })
    }

    fn from_env() -> Result<Self, String> {
        let address = |name: &str| match setting(name, "").as_str() {
            "" => Ok(None),
            text => text
                .parse()
                .map(Some)
                .map_err(|_| format!("{name} must be an address")),
        };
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
            preferred_node: setting("GOOSE_SPAWNER_PREFERRED_NODE", ""),
            cache_claim: setting("GOOSE_SPAWNER_CACHE_CLAIM", ""),
            gateway_route: setting("GOOSE_SPAWNER_GATEWAY_ROUTE", ""),
            subscription_jobs: listed("GOOSE_SPAWNER_SUBSCRIPTION_JOBS"),
            open_jobs: listed("GOOSE_SPAWNER_OPEN_JOBS"),
            code_claim: setting("GOOSE_SPAWNER_CODE_CLAIM", ""),
            code_jobs: listed("GOOSE_SPAWNER_CODE_JOBS"),
            hosts_listen: address("GOOSE_SPAWNER_HOSTS_LISTEN")?,
            approvals_listen: address("GOOSE_SPAWNER_APPROVALS_LISTEN")?,
            hosts: listed("GOOSE_SPAWNER_HOSTS"),
            host_jobs: listed("GOOSE_SPAWNER_HOST_JOBS"),
            ssh_jobs: listed("GOOSE_SPAWNER_SSH_JOBS"),
            approval_wait_seconds: number("GOOSE_SPAWNER_APPROVAL_WAIT", "600")?,
            tools: listed("GOOSE_SPAWNER_TOOLS")
                .iter()
                .map(|pair| {
                    pair.split_once('=')
                        .map(|(route, jobs)| {
                            let jobs = jobs.split('|').map(str::to_string).collect();
                            (route.to_string(), jobs)
                        })
                        .ok_or("GOOSE_SPAWNER_TOOLS must be route=job|job pairs".to_string())
                })
                .collect::<Result<_, _>>()?,
            models: listed("GOOSE_SPAWNER_MODELS")
                .iter()
                .map(|pair| {
                    pair.split_once('=')
                        .map(|(tier, model)| (tier.to_string(), model.to_string()))
                        .ok_or("GOOSE_SPAWNER_MODELS must be tier=model pairs".to_string())
                })
                .collect::<Result<_, _>>()?,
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
    Create {
        workspace_bytes: u64,
        #[serde(flatten)]
        wanted: Wanted,
    },
    Attach {
        id: String,
    },
    Get {
        id: String,
    },
    Delete {
        id: String,
    },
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

fn pod(settings: &Settings, id: &str, router: IpAddr, granted: &Granted) -> serde_json::Value {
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
    let mut env = |name: &str, value: &str| {
        if let Some(env) = pod["spec"]["containers"][0]["env"].as_array_mut() {
            env.push(json!({"name": name, "value": value}));
        }
    };
    // The agent sends a placeholder for the one credential its route swaps; the other
    // kind is emptied so the image's own setting cannot choose for it.
    let (route, key, token) = if granted.subscription {
        ("anthropic", "", "placeholder-replaced-by-router")
    } else {
        (
            settings.gateway_route.as_str(),
            "placeholder-replaced-by-router",
            "",
        )
    };
    let model_route = format!("{routes}/{route}");
    env("ANTHROPIC_BASE_URL", &model_route);
    env("ANTHROPIC_HOST", &model_route);
    env("ANTHROPIC_API_KEY", key);
    env("CLAUDE_CODE_OAUTH_TOKEN", token);
    if let Some((_, model)) = &granted.model {
        env("ANTHROPIC_MODEL", model);
    }
    if let Some(small) = &granted.small_model {
        env("ANTHROPIC_SMALL_FAST_MODEL", small);
        env("ANTHROPIC_DEFAULT_HAIKU_MODEL", small);
    }
    if !granted.tools.is_empty() {
        env("GOOSE_SANDBOX_TOOL_ROUTES", &granted.tools.join(" "));
    }
    // The router tells sandboxes apart by these.
    let labels = &mut pod["metadata"]["labels"];
    labels["goose/billing"] = if granted.subscription {
        "subscription"
    } else {
        "gateway"
    }
    .into();
    labels["goose/network"] = if granted.open { "open" } else { "routes" }.into();
    if !granted.job.is_empty() {
        labels["goose/job"] = granted.job.as_str().into();
    }
    if let Some((tier, _)) = &granted.model {
        labels["goose/model"] = tier.as_str().into();
    }
    for tool in &granted.tools {
        labels[format!("goose/tools-{tool}")] = "granted".into();
    }
    if !granted.ssh_hosts.is_empty() {
        // The router reads which machines from the pod, never from what the sandbox says.
        labels["goose/ssh"] = "granted".into();
        let hosts = granted.ssh_hosts.join(",");
        pod["metadata"]["annotations"]["goose/ssh-hosts"] = hosts.as_str().into();
        if let Some(env) = pod["spec"]["containers"][0]["env"].as_array_mut() {
            env.push(json!({"name": "GOOSE_SANDBOX_SSH_HOSTS", "value": hosts}));
        }
    }
    if !settings.node.is_empty() {
        pod["spec"]["nodeSelector"] = json!({"kubernetes.io/hostname": settings.node});
        pod["spec"]["tolerations"] = json!([{"operator": "Exists"}]);
    } else if !settings.preferred_node.is_empty() {
        pod["spec"]["tolerations"] = json!([{"operator": "Exists"}]);
        pod["spec"]["affinity"] = json!({"nodeAffinity": {
            "preferredDuringSchedulingIgnoredDuringExecution": [{
                "weight": 100,
                "preference": {"matchExpressions": [{
                    "key": "kubernetes.io/hostname",
                    "operator": "In",
                    "values": [settings.preferred_node],
                }]},
            }],
        }});
    }
    if granted.code {
        pod["metadata"]["labels"]["goose/code"] = "granted".into();
        let volume = json!({
            "name": "code",
            "persistentVolumeClaim": {"claimName": settings.code_claim, "readOnly": true},
        });
        let mount = json!({"name": "code", "mountPath": "/code", "readOnly": true});
        if let Some(volumes) = pod["spec"]["volumes"].as_array_mut() {
            volumes.push(volume);
        }
        if let Some(mounts) = pod["spec"]["containers"][0]["volumeMounts"].as_array_mut() {
            mounts.push(mount);
        }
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
    granted: &Granted,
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
    let manifest = pod(settings, &id, router_address(settings).await?, granted).to_string();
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

/// Carries one connection's bytes to and from a runner's until either side ends.
/// Ends when the caller has hung up, which shows even while what it sent is still unread.
async fn left(caller: &OwnedReadHalf) {
    loop {
        match caller.ready(tokio::io::Interest::READABLE).await {
            Ok(state) if !state.is_read_closed() => {}
            _ => return,
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

async fn relay(
    mut host: TcpStream,
    reader: &mut BufReader<OwnedReadHalf>,
    writer: &mut OwnedWriteHalf,
) {
    let (mut from_host, mut to_host) = host.split();
    tokio::select! {
        _ = tokio::io::copy(reader, &mut to_host) => {}
        _ = tokio::io::copy(&mut from_host, writer) => {}
    }
}

async fn connection(
    stream: TcpStream,
    peer: SocketAddr,
    settings: Arc<Settings>,
    hosts: Arc<hosts::Hosts>,
) {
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
        Ok(Request::Create {
            workspace_bytes,
            wanted,
        }) => {
            let created = match settings.grant(&wanted) {
                Ok(Granted {
                    host: Some(host),
                    job,
                    ..
                }) => {
                    let wait = Duration::from_secs(settings.approval_wait_seconds);
                    let named = wanted.request.len() <= 80
                        && wanted
                            .request
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c));
                    if named {
                        let work = hosts::Work {
                            host: &host,
                            job: &job,
                            request: &wanted.request,
                        };
                        match hosts.approved(&work, wait, left(reader.get_ref())).await {
                            Ok(id) => hosts
                                .fill(&work, &id, workspace_bytes, &mut reader)
                                .await
                                .map(|()| id),
                            Err(refused) => Err(refused),
                        }
                    } else {
                        Err("the request's name is not a plain name".to_string())
                    }
                }
                Ok(granted) => create(&settings, workspace_bytes, &granted, &mut reader).await,
                Err(refused) => Err(refused),
            };
            if let Ok(created) = &created {
                id = Some(created.clone());
                sandbox_address = address(&settings, created).await;
                reply(&mut writer, json!({"ok": true, "id": created})).await;
            }
            created.map(|_| ())
        }
        Ok(Request::Attach { id }) => match hosts.host_of(&id) {
            Some(host) => match hosts.attach(&host, &id).await {
                Ok(agent) => {
                    reply(&mut writer, json!({"ok": true})).await;
                    relay(agent, &mut reader, &mut writer).await;
                    Ok(())
                }
                Err(error) => Err(error),
            },
            None => attach(&settings, &id, &mut reader, &mut writer).await,
        },
        Ok(Request::Get { id }) => match hosts.host_of(&id) {
            Some(host) => match hosts.get(&host, &id).await {
                Ok(mut archive) => {
                    reply(&mut writer, json!({"ok": true})).await;
                    let _ = tokio::io::copy(&mut archive, &mut writer).await;
                    Ok(())
                }
                Err(error) => Err(error),
            },
            None => get(&settings, &id, &mut writer).await,
        },
        Ok(Request::Delete { id }) => {
            let deleted = match hosts.host_of(&id) {
                Some(host) => hosts.delete(&host, &id).await,
                None => delete(&settings, &id).await,
            };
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

mod hosts;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let settings = Arc::new(Settings::from_env()?);
    let hosts = Arc::new(hosts::Hosts::new(&settings.hosts)?);
    if let (Some(listen), Some(approvals)) = (settings.hosts_listen, settings.approvals_listen) {
        let listener = TcpListener::bind(listen).await?;
        eprintln!("goose-sandbox-spawner listening for host runners on {listen}");
        let serving = hosts.clone();
        tokio::spawn(async move { serving.serve(listener).await });
        let listener = TcpListener::bind(approvals).await?;
        eprintln!("goose-sandbox-spawner listening for approvals on {approvals}");
        let serving = hosts.clone();
        tokio::spawn(async move { serving.serve_approvals(listener).await });
    }
    let listener = TcpListener::bind(settings.listen).await?;
    eprintln!("goose-sandbox-spawner listening on {}", settings.listen);
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                if let Ok((stream, peer)) = accepted {
                    tokio::spawn(connection(stream, peer, settings.clone(), hosts.clone()));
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
                workspace_bytes: 42,
                wanted: Wanted::default(),
            })
        );
        assert_eq!(
            parse(
                r#"{"op":"create","workspace_bytes":1,"job":"briefs","model":"small","subscription":true}"#
            ),
            Ok(Request::Create {
                workspace_bytes: 1,
                wanted: Wanted {
                    job: "briefs".into(),
                    model: "small".into(),
                    subscription: true,
                    open: false,
                    code: false,
                    tools: vec![],
                    ssh_hosts: vec![],
                    host: String::new(),
                    request: String::new(),
                },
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
        let granted = settings.grant(&Wanted::default()).unwrap();
        let anywhere = pod(&settings, ID, "10.0.0.7".parse().unwrap(), &granted);
        assert!(anywhere["spec"].get("nodeSelector").is_none());
        settings.node = "worker-2".to_string();
        let pinned = pod(&settings, ID, "10.0.0.7".parse().unwrap(), &granted);
        assert_eq!(
            pinned["spec"]["nodeSelector"]["kubernetes.io/hostname"],
            "worker-2"
        );
        assert_eq!(pinned["spec"]["tolerations"][0]["operator"], "Exists");
    }

    #[test]
    fn the_pod_reads_the_build_cache_where_there_is_one() {
        let mut settings = Settings::from_env().unwrap();
        let granted = settings.grant(&Wanted::default()).unwrap();
        let without = pod(&settings, ID, "10.0.0.7".parse().unwrap(), &granted);
        assert_eq!(without["spec"]["volumes"].as_array().unwrap().len(), 3);
        settings.cache_claim = "build-cache".to_string();
        let with = pod(&settings, ID, "10.0.0.7".parse().unwrap(), &granted);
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
        let granted = settings.grant(&Wanted::default()).unwrap();
        let pod = pod(&settings, ID, "10.0.0.7".parse().unwrap(), &granted);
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

    fn env_of(pod: &serde_json::Value, name: &str) -> Option<String> {
        pod["spec"]["containers"][0]["env"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["name"] == name)
            .map(|entry| entry["value"].as_str().unwrap().to_string())
    }

    fn gateway_settings() -> Settings {
        let mut settings = Settings::from_env().unwrap();
        settings.gateway_route = "model".into();
        settings.subscription_jobs = vec!["briefs".into()];
        settings.models = vec![
            ("small".into(), "little-1".into()),
            ("standard".into(), "middle-1".into()),
        ];
        settings
    }

    #[test]
    fn a_sandbox_uses_the_gateway_unless_its_job_is_let_onto_the_subscription() {
        let settings = gateway_settings();
        let wanted = |job: &str, subscription: bool| Wanted {
            job: job.into(),
            subscription,
            ..Wanted::default()
        };
        let router = "10.0.0.7".parse().unwrap();

        let default = settings.grant(&wanted("anything", false)).unwrap();
        let default = pod(&settings, ID, router, &default);
        assert_eq!(
            env_of(&default, "ANTHROPIC_BASE_URL").unwrap(),
            "http://10.0.0.7:8080/model"
        );
        assert_eq!(env_of(&default, "CLAUDE_CODE_OAUTH_TOKEN").unwrap(), "");
        assert!(!env_of(&default, "ANTHROPIC_API_KEY").unwrap().is_empty());
        assert_eq!(default["metadata"]["labels"]["goose/billing"], "gateway");
        assert_eq!(default["metadata"]["labels"]["goose/job"], "anything");

        let listed = settings.grant(&wanted("briefs", true)).unwrap();
        let listed = pod(&settings, ID, router, &listed);
        assert_eq!(
            env_of(&listed, "ANTHROPIC_BASE_URL").unwrap(),
            "http://10.0.0.7:8080/anthropic"
        );
        assert_eq!(env_of(&listed, "ANTHROPIC_API_KEY").unwrap(), "");
        assert_eq!(
            listed["metadata"]["labels"]["goose/billing"],
            "subscription"
        );

        assert!(settings.grant(&wanted("anything", true)).is_err());
        assert!(settings.grant(&wanted("", true)).is_err());
        assert!(settings.grant(&wanted("not a name", false)).is_err());
    }

    #[test]
    fn a_sandbox_gets_the_model_of_its_tier() {
        let settings = gateway_settings();
        let tier = |model: &str| Wanted {
            model: model.into(),
            ..Wanted::default()
        };
        let router = "10.0.0.7".parse().unwrap();
        let standard = pod(&settings, ID, router, &settings.grant(&tier("")).unwrap());
        assert_eq!(env_of(&standard, "ANTHROPIC_MODEL").unwrap(), "middle-1");
        assert_eq!(
            env_of(&standard, "ANTHROPIC_SMALL_FAST_MODEL").unwrap(),
            "little-1"
        );
        let small = pod(
            &settings,
            ID,
            router,
            &settings.grant(&tier("small")).unwrap(),
        );
        assert_eq!(env_of(&small, "ANTHROPIC_MODEL").unwrap(), "little-1");
        assert_eq!(small["metadata"]["labels"]["goose/model"], "small");
        assert!(settings.grant(&tier("large")).is_err());
    }

    #[test]
    fn open_network_access_is_only_for_listed_jobs() {
        let mut settings = gateway_settings();
        let open = |job: &str| Wanted {
            job: job.into(),
            open: true,
            ..Wanted::default()
        };
        assert!(settings.grant(&open("research")).is_err());
        settings.open_jobs = vec!["research".into()];
        let granted = settings.grant(&open("research")).unwrap();
        let pod = pod(&settings, ID, "10.0.0.7".parse().unwrap(), &granted);
        assert_eq!(pod["metadata"]["labels"]["goose/network"], "open");
    }

    #[tokio::test]
    async fn a_caller_that_hangs_up_is_noticed_while_its_workspace_is_unread() {
        use tokio::io::AsyncWriteExt;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut caller = TcpStream::connect(address).await.unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        let (reader, _writer) = stream.into_split();
        caller.write_all(b"a workspace nobody read").await.unwrap();
        let still_there = tokio::time::timeout(Duration::from_millis(300), left(&reader)).await;
        assert!(still_there.is_err());
        drop(caller);
        tokio::time::timeout(Duration::from_secs(5), left(&reader))
            .await
            .unwrap();
    }

    #[test]
    fn the_code_volume_is_only_for_listed_jobs_and_read_only() {
        let mut settings = gateway_settings();
        let reads = |job: &str| Wanted {
            job: job.into(),
            code: true,
            ..Wanted::default()
        };
        settings.code_jobs = vec!["briefs".into()];
        assert!(settings.grant(&reads("briefs")).is_err());
        settings.code_claim = "code".into();
        assert!(settings.grant(&reads("other")).is_err());
        let granted = settings.grant(&reads("briefs")).unwrap();
        let with = pod(&settings, ID, "10.0.0.7".parse().unwrap(), &granted);
        assert_eq!(with["metadata"]["labels"]["goose/code"], "granted");
        let mounted = |pod: &serde_json::Value| {
            pod["spec"]["containers"][0]["volumeMounts"]
                .as_array()
                .unwrap()
                .iter()
                .find(|mount| mount["mountPath"] == "/code")
                .cloned()
        };
        assert_eq!(mounted(&with).unwrap()["readOnly"], true);
        let plain = settings.grant(&Wanted::default()).unwrap();
        let without = pod(&settings, ID, "10.0.0.7".parse().unwrap(), &plain);
        assert!(mounted(&without).is_none());
    }

    #[test]
    fn a_sandbox_gets_only_the_tools_its_job_may_have() {
        let mut settings = gateway_settings();
        settings.tools = vec![("notes".into(), vec!["briefs".into()])];
        let wanted = |job: &str, tool: &str| Wanted {
            job: job.into(),
            tools: vec![tool.into()],
            ..Wanted::default()
        };
        assert!(settings.grant(&wanted("other", "notes")).is_err());
        assert!(settings.grant(&wanted("briefs", "mail")).is_err());
        let granted = settings.grant(&wanted("briefs", "notes")).unwrap();
        let pod = pod(&settings, ID, "10.0.0.7".parse().unwrap(), &granted);
        assert_eq!(env_of(&pod, "GOOSE_SANDBOX_TOOL_ROUTES").unwrap(), "notes");
        assert_eq!(pod["metadata"]["labels"]["goose/tools-notes"], "granted");
    }

    #[test]
    fn a_sandbox_is_given_machines_to_reach_only_where_its_job_may() {
        let mut settings = gateway_settings();
        settings.ssh_jobs = vec!["look".into()];
        let wanted = |job: &str, hosts: &[&str]| Wanted {
            job: job.into(),
            ssh_hosts: hosts.iter().map(|host| host.to_string()).collect(),
            ..Wanted::default()
        };
        assert!(settings.grant(&wanted("other", &["web=10.0.0.5"])).is_err());
        for bad in [
            &["web=example.com"][..],
            &["web"],
            &["=10.0.0.5"],
            &["-oX=10.0.0.5"],
            &["web=10.0.0.5,db=10.0.0.6"],
            &["web=10.0.0.5", "web=10.0.0.6"],
            &[
                "a=10.0.0.1",
                "b=10.0.0.2",
                "c=10.0.0.3",
                "d=10.0.0.4",
                "e=10.0.0.5",
                "f=10.0.0.6",
            ],
        ] {
            assert!(settings.grant(&wanted("look", bad)).is_err(), "{bad:?}");
        }
        let granted = settings
            .grant(&wanted("look", &["web-1=10.0.0.5", "db=100.64.0.9"]))
            .unwrap();
        let pod = pod(&settings, ID, "10.0.0.7".parse().unwrap(), &granted);
        assert_eq!(pod["metadata"]["labels"]["goose/ssh"], "granted");
        assert_eq!(
            pod["metadata"]["annotations"]["goose/ssh-hosts"],
            "web-1=10.0.0.5,db=100.64.0.9"
        );
        assert_eq!(
            env_of(&pod, "GOOSE_SANDBOX_SSH_HOSTS").unwrap(),
            "web-1=10.0.0.5,db=100.64.0.9"
        );
        let plain = settings.grant(&wanted("look", &[])).unwrap();
        let without = super::pod(&settings, ID, "10.0.0.7".parse().unwrap(), &plain);
        assert!(without["metadata"]["labels"]["goose/ssh"].is_null());
    }
}
