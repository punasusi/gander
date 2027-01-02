//! Who is calling: the pod a request comes from, as the cluster knows it.
//!
//! A caller is known by its address. The cluster's network does not let a pod send from
//! an address other than its own, so the pod that holds the address is the caller, and a
//! route can be kept for pods of one namespace, service account or label. Pods that share
//! their node's address are never recognised.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Deserialize;

/// How long an answer about an address is used again. A pod's address passes to another
/// pod only after the first is gone, which takes longer than this.
const KNOWN_FOR: Duration = Duration::from_secs(20);
/// A pod that has just started may not be listed yet.
const UNKNOWN_FOR: Duration = Duration::from_secs(2);
/// A pod can call before the cluster lists its address, in its first second or two. So
/// an address nobody holds is asked about again, this often and this far apart, before
/// the answer is that nobody does.
const ASKED_AGAIN: u32 = 4;
const ASKED_AGAIN_AFTER: Duration = Duration::from_millis(500);

#[derive(Debug, PartialEq)]
pub struct Pod {
    pub namespace: String,
    pub name: String,
    pub service_account: String,
    pub labels: HashMap<String, String>,
    pub annotations: HashMap<String, String>,
}

/// Which pods a route is for. A pod must match everything that is given.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Caller {
    namespace: String,
    service_account: Option<String>,
    #[serde(default)]
    labels: HashMap<String, String>,
}

impl Caller {
    pub fn matches(&self, pod: &Pod) -> bool {
        self.namespace == pod.namespace
            && self
                .service_account
                .as_ref()
                .is_none_or(|account| *account == pod.service_account)
            && self
                .labels
                .iter()
                .all(|(name, value)| pod.labels.get(name) == Some(value))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Api {
    #[serde(default = "in_cluster_api")]
    url: String,
    #[serde(default = "in_cluster_token")]
    token_file: String,
    #[serde(default = "in_cluster_ca")]
    ca_file: String,
}

fn in_cluster_api() -> String {
    "https://kubernetes.default.svc".into()
}

fn in_cluster_token() -> String {
    "/var/run/secrets/kubernetes.io/serviceaccount/token".into()
}

fn in_cluster_ca() -> String {
    "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt".into()
}

impl Default for Api {
    fn default() -> Self {
        Self {
            url: in_cluster_api(),
            token_file: in_cluster_token(),
            ca_file: in_cluster_ca(),
        }
    }
}

type Seen = HashMap<IpAddr, (Option<Arc<Pod>>, Instant)>;

pub struct Pods {
    api: Api,
    client: reqwest::Client,
    seen: Mutex<Seen>,
}

impl Pods {
    pub fn new(api: Api) -> Result<Self, Box<dyn std::error::Error>> {
        let mut client = reqwest::Client::builder().timeout(Duration::from_secs(5));
        if api.url.starts_with("https://") {
            let ca = std::fs::read(&api.ca_file)
                .map_err(|error| format!("cluster ca_file {}: {error}", api.ca_file))?;
            client = client
                .tls_built_in_root_certs(false)
                .add_root_certificate(reqwest::Certificate::from_pem(&ca)?);
        }
        Ok(Self {
            api,
            client: client.build()?,
            seen: Mutex::default(),
        })
    }

    /// Writes one value of a Secret, leaving its other values as they are.
    pub async fn keep(
        &self,
        namespace: &str,
        secret: &str,
        key: &str,
        value: &str,
    ) -> Result<(), String> {
        let token = std::fs::read_to_string(&self.api.token_file)
            .map_err(|error| format!("cluster token_file: {error}"))?;
        let status = self
            .client
            .patch(format!(
                "{}/api/v1/namespaces/{namespace}/secrets/{secret}",
                self.api.url
            ))
            .bearer_auth(token.trim())
            .header("content-type", "application/merge-patch+json")
            .body(serde_json::json!({"stringData": {key: value}}).to_string())
            .send()
            .await
            .map_err(|error| error.without_url().to_string())?
            .status();
        if status.is_success() {
            Ok(())
        } else {
            Err(format!("the cluster answered {status}"))
        }
    }

    /// The pod at this address, or `None` when there is none, more than one, or the
    /// cluster could not be asked.
    pub async fn at(&self, address: IpAddr) -> Option<Arc<Pod>> {
        {
            let mut seen = self
                .seen
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if seen.len() > 10_000 {
                seen.retain(|_, (_, since)| since.elapsed() < KNOWN_FOR);
            }
            if let Some((pod, since)) = seen.get(&address) {
                let kept = if pod.is_some() {
                    KNOWN_FOR
                } else {
                    UNKNOWN_FOR
                };
                if since.elapsed() < kept {
                    return pod.clone();
                }
            }
        }
        let mut asked = 0;
        let pod = loop {
            match self.ask(address).await {
                Ok(None) if asked < ASKED_AGAIN => {
                    asked += 1;
                    tokio::time::sleep(ASKED_AGAIN_AFTER).await;
                }
                Ok(pod) => break pod.map(Arc::new),
                Err(error) => {
                    eprintln!("{}", serde_json::json!({"cluster": "pods", "error": error}));
                    break None;
                }
            }
        };
        self.seen
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(address, (pod.clone(), Instant::now()));
        pod
    }

    async fn ask(&self, address: IpAddr) -> Result<Option<Pod>, String> {
        let token = std::fs::read_to_string(&self.api.token_file).unwrap_or_default();
        let url = format!(
            "{}/api/v1/pods?fieldSelector=status.podIP%3D{address}",
            self.api.url.trim_end_matches('/')
        );
        let response = self
            .client
            .get(url)
            .bearer_auth(token.trim())
            .send()
            .await
            .map_err(|error| error.without_url().to_string())?;
        if !response.status().is_success() {
            return Err(format!("the cluster answered {}", response.status()));
        }
        let list: serde_json::Value = response
            .json()
            .await
            .map_err(|error| error.without_url().to_string())?;
        Ok(pod_at(&list, address))
    }
}

/// Picks the one live pod that holds the address out of what the cluster listed.
fn pod_at(list: &serde_json::Value, address: IpAddr) -> Option<Pod> {
    let address = address.to_string();
    let mut live = list["items"].as_array()?.iter().filter(|pod| {
        let phase = pod["status"]["phase"].as_str().unwrap_or_default();
        pod["status"]["podIP"].as_str() == Some(address.as_str())
            && (phase == "Running" || phase == "Pending")
            && pod["spec"]["hostNetwork"].as_bool() != Some(true)
            && pod["metadata"]["deletionTimestamp"].is_null()
    });
    let pod = live.next()?;
    if live.next().is_some() {
        return None;
    }
    let text = |value: &serde_json::Value| value.as_str().map(str::to_string);
    let texts = |values: &serde_json::Value| -> HashMap<String, String> {
        values
            .as_object()
            .map(|values| {
                values
                    .iter()
                    .filter_map(|(name, value)| Some((name.clone(), text(value)?)))
                    .collect()
            })
            .unwrap_or_default()
    };
    Some(Pod {
        namespace: text(&pod["metadata"]["namespace"])?,
        name: text(&pod["metadata"]["name"])?,
        service_account: text(&pod["spec"]["serviceAccountName"]).unwrap_or_default(),
        labels: texts(&pod["metadata"]["labels"]),
        annotations: texts(&pod["metadata"]["annotations"]),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listed(pods: serde_json::Value) -> serde_json::Value {
        serde_json::json!({ "items": pods })
    }

    fn pod(name: &str, phase: &str) -> serde_json::Value {
        serde_json::json!({
            "metadata": {"namespace": "work", "name": name, "labels": {"tier": "one"}},
            "spec": {"serviceAccountName": "runner"},
            "status": {"phase": phase, "podIP": "10.0.0.9"},
        })
    }

    #[test]
    fn the_live_pod_at_an_address_is_the_caller() {
        let address: IpAddr = "10.0.0.9".parse().unwrap();
        let found = pod_at(
            &listed(serde_json::json!([
                pod("old", "Succeeded"),
                pod("new", "Running")
            ])),
            address,
        )
        .unwrap();
        assert_eq!(found.name, "new");
        assert_eq!(found.service_account, "runner");
        let caller = |text: &str| toml::from_str::<Caller>(text).unwrap();
        assert!(caller(r#"namespace = "work""#).matches(&found));
        assert!(caller(
            r#"namespace = "work"
            service_account = "runner"
            labels = { tier = "one" }"#
        )
        .matches(&found));
        assert!(!caller(r#"namespace = "other""#).matches(&found));
        assert!(!caller(
            r#"namespace = "work"
            labels = { tier = "two" }"#
        )
        .matches(&found));
    }

    #[test]
    fn an_address_that_is_not_one_pods_own_names_nobody() {
        let address: IpAddr = "10.0.0.9".parse().unwrap();
        let two = listed(serde_json::json!([
            pod("a", "Running"),
            pod("b", "Running")
        ]));
        assert_eq!(pod_at(&two, address), None);
        let mut on_the_node = pod("a", "Running");
        on_the_node["spec"]["hostNetwork"] = true.into();
        assert_eq!(
            pod_at(&listed(serde_json::json!([on_the_node])), address),
            None
        );
        let mut leaving = pod("a", "Running");
        leaving["metadata"]["deletionTimestamp"] = "2026-01-01T00:00:00Z".into();
        assert_eq!(pod_at(&listed(serde_json::json!([leaving])), address), None);
        assert_eq!(pod_at(&listed(serde_json::json!([])), address), None);
    }
}
