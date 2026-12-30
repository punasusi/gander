//! Work that runs on a named machine and not in a sandbox.
//!
//! This is the exception: on a host the agent has whatever that machine has. So a host
//! is only used when the job is listed for it, a runner on that machine has connected
//! and proved it holds the host's token, and someone other than the caller has approved
//! this one piece of work.
//!
//! A runner dials in and waits. Each of its connections carries one operation: put a
//! workspace there, run the agent on it, take the workspace back, or remove it.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Notify};

const LINE: u64 = 1024;
const HANDSHAKE: Duration = Duration::from_secs(15);
/// How long an operation waits for a runner's connection to be there.
const RUNNER_WAIT: Duration = Duration::from_secs(20);

/// Work asked for on a host: where, for which job, and the caller's name for it.
pub struct Work<'a> {
    pub host: &'a str,
    pub job: &'a str,
    pub request: &'a str,
}

struct Pending {
    host: String,
    job: String,
    request: String,
    since: Instant,
    decide: oneshot::Sender<bool>,
}

#[derive(Default)]
pub struct Hosts {
    /// The file holding each host's token, by host.
    tokens: HashMap<String, String>,
    idle: Mutex<HashMap<String, VecDeque<TcpStream>>>,
    arrived: Notify,
    /// Which host each piece of work is on. Kept in memory: work on a host does not
    /// outlast this service.
    work: Mutex<HashMap<String, String>>,
    pending: Mutex<HashMap<String, Pending>>,
}

/// Whether a runner's answer to the nonce shows that it holds the token.
fn holds(token: &str, nonce: &str, proof: &str) -> bool {
    let given: Option<Vec<u8>> = (0..proof.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(proof.get(at..at + 2)?, 16).ok())
        .collect();
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, token.trim().as_bytes());
    given.is_some_and(|given| ring::hmac::verify(&key, nonce.as_bytes(), &given).is_ok())
}

async fn line(stream: &mut TcpStream) -> Option<serde_json::Value> {
    let mut text = Vec::new();
    // Byte by byte: what follows the line is not this function's to take.
    let mut byte = [0u8; 1];
    while text.len() < LINE as usize {
        if stream.read(&mut byte).await.ok()? == 0 {
            return None;
        }
        if byte[0] == b'\n' {
            return serde_json::from_slice(&text).ok();
        }
        text.push(byte[0]);
    }
    None
}

impl Hosts {
    /// `pairs` are `host=token-file`.
    pub fn new(pairs: &[String]) -> Result<Self, String> {
        let tokens = pairs
            .iter()
            .map(|pair| {
                pair.split_once('=')
                    .map(|(host, file)| (host.to_string(), file.to_string()))
                    .ok_or("GOOSE_SPAWNER_HOSTS must be host=token-file pairs".to_string())
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            tokens,
            ..Self::default()
        })
    }

    pub fn host_of(&self, id: &str) -> Option<String> {
        self.work.lock().ok()?.get(id).cloned()
    }

    /// Takes in the runners that dial in.
    pub async fn serve(&self, listener: TcpListener) {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            let nonce = uuid::Uuid::new_v4().simple().to_string();
            let greeted = async {
                stream
                    .write_all(format!("{}\n", json!({"nonce": nonce})).as_bytes())
                    .await
                    .ok()?;
                line(&mut stream).await
            };
            // One runner at a time is greeted, briefly, so a silent caller holds up
            // nothing for long.
            let Ok(Some(answer)) = tokio::time::timeout(HANDSHAKE, greeted).await else {
                continue;
            };
            let host = answer["host"].as_str().unwrap_or_default().to_string();
            let known = self
                .tokens
                .get(&host)
                .and_then(|file| std::fs::read_to_string(file).ok())
                .filter(|token| !token.trim().is_empty())
                .is_some_and(|token| {
                    holds(&token, &nonce, answer["proof"].as_str().unwrap_or_default())
                });
            if !known {
                eprintln!(
                    "{}",
                    json!({"host": host, "error": "a runner that is not this host's"})
                );
                continue;
            }
            if let Ok(mut idle) = self.idle.lock() {
                let waiting = idle.entry(host).or_default();
                // A runner keeps a few connections; old ones may be dead and are let go.
                while waiting.len() >= 8 {
                    waiting.pop_front();
                }
                waiting.push_back(stream);
            }
            self.arrived.notify_waiters();
        }
    }

    /// A connection of the host's runner that took the operation, answered and is ready
    /// for what follows.
    async fn start(&self, host: &str, operation: serde_json::Value) -> Result<TcpStream, String> {
        let until = Instant::now() + RUNNER_WAIT;
        loop {
            let waiting = self
                .idle
                .lock()
                .ok()
                .and_then(|mut idle| idle.get_mut(host)?.pop_back());
            match waiting {
                Some(mut stream) => {
                    // A connection that went away while it waited fails here, and the
                    // next one is tried.
                    if stream
                        .write_all(format!("{operation}\n").as_bytes())
                        .await
                        .is_err()
                    {
                        continue;
                    }
                    return Ok(stream);
                }
                None if Instant::now() >= until => {
                    return Err(format!("no runner of the host '{host}' is connected"))
                }
                None => {
                    let _ =
                        tokio::time::timeout(Duration::from_secs(1), self.arrived.notified()).await;
                }
            }
        }
    }

    async fn agreed(stream: &mut TcpStream, what: &str) -> Result<(), String> {
        match line(stream).await {
            Some(answer) if answer["ok"] == true => Ok(()),
            _ => Err(format!("{what} on the host failed")),
        }
    }

    /// Waits until someone approves this work, and gives it its id. Work whose caller
    /// leaves first is dropped, so nobody is asked to approve it for no one.
    pub async fn approved(
        &self,
        Work { host, job, request }: &Work<'_>,
        approval_wait: Duration,
        caller_left: impl std::future::Future<Output = ()>,
    ) -> Result<String, String> {
        let id = uuid::Uuid::new_v4().hyphenated().to_string();
        let (decide, decided) = oneshot::channel();
        if let Ok(mut pending) = self.pending.lock() {
            pending.insert(
                id.clone(),
                Pending {
                    host: host.to_string(),
                    job: job.to_string(),
                    request: request.to_string(),
                    since: Instant::now(),
                    decide,
                },
            );
        }
        let approved = tokio::select! {
            approved = tokio::time::timeout(approval_wait, decided) => Some(approved),
            () = caller_left => None,
        };
        if let Ok(mut pending) = self.pending.lock() {
            pending.remove(&id);
        }
        match approved {
            Some(Ok(Ok(true))) => Ok(id),
            Some(Ok(_)) => Err("running on the host was not approved".into()),
            Some(Err(_)) => Err("nobody approved running on the host in time".into()),
            None => Err("the caller left before the work was approved".into()),
        }
    }

    /// Puts approved work's workspace on its host.
    pub async fn fill<R: tokio::io::AsyncRead + Unpin>(
        &self,
        Work { host, job, .. }: &Work<'_>,
        id: &str,
        workspace_bytes: u64,
        reader: &mut R,
    ) -> Result<(), String> {
        let mut stream = self
            .start(
                host,
                json!({"op": "fill", "id": id, "bytes": workspace_bytes, "job": job}),
            )
            .await?;
        let copied = tokio::io::copy(&mut reader.take(workspace_bytes), &mut stream).await;
        let filled = match copied {
            Ok(bytes) if bytes == workspace_bytes => {
                Self::agreed(&mut stream, "filling the workspace").await
            }
            _ => Err("filling the workspace on the host failed".to_string()),
        };
        if let Err(error) = filled {
            // The host keeps nothing of work that never started.
            drop(stream);
            let _ = self.delete(host, id).await;
            return Err(error);
        }
        if let Ok(mut work) = self.work.lock() {
            work.insert(id.to_string(), host.to_string());
        }
        Ok(())
    }

    /// The agent's input and output on the host, once it has started.
    pub async fn attach(&self, host: &str, id: &str) -> Result<TcpStream, String> {
        let mut stream = self.start(host, json!({"op": "attach", "id": id})).await?;
        Self::agreed(&mut stream, "starting the agent").await?;
        Ok(stream)
    }

    /// The workspace as an archive, read until the connection ends.
    pub async fn get(&self, host: &str, id: &str) -> Result<TcpStream, String> {
        let mut stream = self.start(host, json!({"op": "get", "id": id})).await?;
        Self::agreed(&mut stream, "reading the workspace").await?;
        Ok(stream)
    }

    pub async fn delete(&self, host: &str, id: &str) -> Result<(), String> {
        let mut stream = self.start(host, json!({"op": "delete", "id": id})).await?;
        Self::agreed(&mut stream, "removing the workspace").await?;
        if let Ok(mut work) = self.work.lock() {
            work.remove(id);
        }
        Ok(())
    }

    /// Answers whoever may approve: what is waiting, and their yes or no to one of them.
    pub async fn serve_approvals(&self, listener: TcpListener) {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                continue;
            };
            let (reader, mut writer) = stream.into_split();
            let mut request = String::new();
            let read = tokio::time::timeout(
                HANDSHAKE,
                BufReader::new(reader).take(LINE).read_line(&mut request),
            )
            .await;
            if !matches!(read, Ok(Ok(count)) if count > 0) {
                continue;
            }
            let request: serde_json::Value = serde_json::from_str(&request).unwrap_or_default();
            let answer = self.approval(&request);
            let _ = writer.write_all(format!("{answer}\n").as_bytes()).await;
            let _ = writer.shutdown().await;
            println!("{}", json!({"approvals": request, "answer": answer["ok"]}));
        }
    }

    fn approval(&self, request: &serde_json::Value) -> serde_json::Value {
        let Ok(mut pending) = self.pending.lock() else {
            return json!({"ok": false});
        };
        let decision = match request["op"].as_str() {
            Some("pending") => {
                let waiting: Vec<_> = pending
                    .iter()
                    .map(|(id, work)| {
                        json!({
                            "id": id,
                            "host": work.host,
                            "job": work.job,
                            "request": work.request,
                            "waiting_seconds": work.since.elapsed().as_secs(),
                        })
                    })
                    .collect();
                return json!({"ok": true, "pending": waiting});
            }
            Some("approve") => true,
            Some("deny") => false,
            _ => return json!({"ok": false, "error": "pending, approve or deny"}),
        };
        match pending.remove(request["id"].as_str().unwrap_or_default()) {
            Some(work) => json!({"ok": work.decide.send(decision).is_ok()}),
            None => json!({"ok": false, "error": "nothing is waiting under that id"}),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DESK: Work<'static> = Work {
        host: "desk",
        job: "job",
        request: "r-1",
    };

    /// What a runner answers to a nonce.
    fn proof(token: &str, nonce: &str) -> String {
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, token.trim().as_bytes());
        let signed = ring::hmac::sign(&key, nonce.as_bytes());
        signed
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    #[test]
    fn only_the_holder_of_the_token_can_answer_a_nonce() {
        let answer = proof("token\n", "nonce-1");
        assert!(holds("token", "nonce-1", &answer));
        assert!(!holds("token", "nonce-2", &answer));
        assert!(!holds("other", "nonce-1", &answer));
        assert!(!holds("token", "nonce-1", "not hex"));
        assert!(!holds("token", "nonce-1", ""));
    }

    #[tokio::test]
    async fn work_for_a_host_waits_for_a_yes_and_a_no_ends_it() {
        let hosts = std::sync::Arc::new(Hosts::default());
        let waiting = hosts.clone();
        let work = tokio::spawn(async move {
            waiting
                .approved(&DESK, Duration::from_secs(5), std::future::pending())
                .await
        });
        let id = loop {
            let listed = hosts.approval(&json!({"op": "pending"}));
            if let Some(id) = listed["pending"][0]["id"].as_str() {
                assert_eq!(listed["pending"][0]["host"], "desk");
                assert_eq!(listed["pending"][0]["request"], "r-1");
                break id.to_string();
            }
            tokio::task::yield_now().await;
        };
        assert_eq!(hosts.approval(&json!({"op": "deny", "id": id}))["ok"], true);
        assert!(work.await.unwrap().unwrap_err().contains("not approved"));
        assert_eq!(
            hosts.approval(&json!({"op": "approve", "id": id}))["ok"],
            false
        );
    }

    #[tokio::test]
    async fn work_nobody_approves_is_given_up() {
        let hosts = Hosts::default();
        let refused = hosts
            .approved(&DESK, Duration::from_millis(20), std::future::pending())
            .await;
        assert!(refused.unwrap_err().contains("in time"));
    }

    #[tokio::test]
    async fn work_whose_caller_left_is_dropped_and_no_longer_listed() {
        let hosts = Hosts::default();
        let refused = hosts
            .approved(&DESK, Duration::from_secs(5), std::future::ready(()))
            .await;
        assert!(refused.unwrap_err().contains("the caller left"));
        let listed = hosts.approval(&json!({"op": "pending"}));
        assert_eq!(listed["pending"].as_array().unwrap().len(), 0);
    }
}
