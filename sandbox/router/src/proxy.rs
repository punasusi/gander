//! The HTTPS proxy side of the router.
//!
//! A sandbox asks to `CONNECT host:443`. If a route names that host, the router answers
//! as that host itself, with a certificate from its own authority, and puts every request
//! inside through the route's rules. A sandbox therefore cannot use an allowed host as a
//! blind tunnel, or reach a different site that shares its address.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::http::StatusCode;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

use crate::{audit, Audience, Router};

const MAX_CONNECT_HEAD: usize = 8 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// The router's own certificate authority; sandboxes fetch its certificate from `/ca.pem`.
///
/// Without a key it is made anew each time the router starts, and a sandbox that fetched
/// the certificate before a restart no longer trusts the router after it. Given the same
/// key, every start makes an authority of the same name and key, which is what a
/// certificate is recognised by, so sandboxes go on trusting it.
pub struct Authority {
    pub pem: String,
    certificate: rcgen::Certificate,
    key: KeyPair,
    /// One TLS identity per host, made the first time the host is asked for.
    hosts: Mutex<HashMap<String, Arc<rustls::ServerConfig>>>,
}

impl Authority {
    pub fn new(key_pem: Option<&str>) -> Result<Self, Box<dyn std::error::Error>> {
        let key = match key_pem {
            Some(pem) => KeyPair::from_pem(pem)?,
            None => KeyPair::generate()?,
        };
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "goose sandbox router");
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let certificate = params.self_signed(&key)?;
        Ok(Self {
            pem: certificate.pem(),
            certificate,
            key,
            hosts: Mutex::new(HashMap::new()),
        })
    }

    fn tls_for(&self, host: &str) -> Result<Arc<rustls::ServerConfig>, Box<dyn std::error::Error>> {
        if let Some(config) = self.hosts.lock().unwrap().get(host) {
            return Ok(config.clone());
        }
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(vec![host.to_string()])?;
        params.distinguished_name.push(DnType::CommonName, host);
        let leaf = params.signed_by(&key, &self.certificate, &self.key)?;
        let chain = vec![CertificateDer::from(leaf.der().to_vec())];
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        // ring is the provider the upstream client already uses. It is marked deprecated
        // for lacking post-quantum key exchange, which this hop, from a sandbox to the
        // router beside it, does not need.
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(chain, key)?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let config = Arc::new(config);
        self.hosts
            .lock()
            .unwrap()
            .insert(host.to_string(), config.clone());
        Ok(config)
    }
}

pub async fn serve(listener: TcpListener, router: Arc<Router>, audience: Audience) {
    loop {
        let Ok((stream, peer)) = listener.accept().await else {
            continue;
        };
        let router = router.clone();
        tokio::spawn(async move {
            // A connection that fails has already been logged, or never asked for anything.
            let _ = connection(stream, peer, router, audience).await;
        });
    }
}

/// The host of a `CONNECT host:443 HTTP/1.1` request, or `None` for anything else.
fn connect_host(head: &str) -> Option<&str> {
    let mut parts = head.lines().next()?.split(' ');
    if parts.next()? != "CONNECT" {
        return None;
    }
    let (host, port) = parts.next()?.rsplit_once(':')?;
    (port == "443" && !host.is_empty()).then_some(host)
}

async fn read_head(stream: &mut TcpStream) -> Option<String> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    // Byte by byte, so nothing after the blank line is taken from the TLS handshake.
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= MAX_CONNECT_HEAD || stream.read(&mut byte).await.ok()? == 0 {
            return None;
        }
        head.push(byte[0]);
    }
    String::from_utf8(head).ok()
}

async fn connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    router: Arc<Router>,
    audience: Audience,
) -> Result<(), Box<dyn std::error::Error>> {
    let head = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_head(&mut stream))
        .await
        .ok()
        .flatten();
    let host = head.as_deref().and_then(connect_host).map(str::to_string);
    let allowed = host
        .as_deref()
        .filter(|host| router.routes_for_host(audience, host).next().is_some());
    if let (None, Some(host)) = (allowed, host.as_deref()) {
        if let Some(route) = router.tunnel_for(audience, peer.ip()).await {
            return tunnel(stream, peer, &router, route, host).await;
        }
    }
    let Some(host) = allowed.map(str::to_string) else {
        let target = head
            .as_deref()
            .and_then(|head| head.lines().next())
            .and_then(|line| line.split(' ').nth(1))
            .unwrap_or("");
        audit(
            peer,
            host.as_deref(),
            "CONNECT",
            target,
            None,
            crate::Outcome {
                status: StatusCode::FORBIDDEN,
                refused: Some("no route for this host".to_string()),
                called: None,
                caller: None,
            },
        );
        stream
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            .await?;
        return Ok(());
    };

    let tls = router.authority.tls_for(&host)?;
    stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    let stream =
        tokio::time::timeout(HANDSHAKE_TIMEOUT, TlsAcceptor::from(tls).accept(stream)).await??;

    let service =
        hyper::service::service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
            let router = router.clone();
            let host = host.clone();
            async move {
                let request = request.map(Body::new);
                Ok::<_, std::convert::Infallible>(
                    router.answer(audience, peer, Some(&host), request).await,
                )
            }
        });
    hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
        .serve_connection(TokioIo::new(stream), service)
        .await
        .map_err(|error| error.to_string())?;
    Ok(())
}

/// Whether an address is out on the internet: not this machine, not a private network,
/// not one shared between a provider's customers.
pub fn is_public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => {
            let shared = v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64;
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || shared)
        }
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_public(IpAddr::V4(v4)),
            None => {
                let first = v6.segments()[0];
                !(v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_multicast()
                    || (first & 0xfe00) == 0xfc00
                    || (first & 0xffc0) == 0xfe80)
            }
        },
    }
}

/// Passes a connection on untouched to a host no route names, for a caller a tunnel
/// route is open to. Only the host is known and logged; what is said inside is not.
async fn tunnel(
    mut stream: TcpStream,
    peer: SocketAddr,
    router: &Router,
    route: &crate::Route,
    host: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let target = format!("{host}:443");
    let log = |status: StatusCode, refused: Option<String>| {
        audit(
            peer,
            Some(host),
            "CONNECT",
            &target,
            refused.is_none().then(|| route.name.clone()),
            crate::Outcome {
                status,
                refused,
                called: None,
                caller: None,
            },
        );
    };
    if let Err(limit) = router.count(route, peer.ip()) {
        log(StatusCode::TOO_MANY_REQUESTS, Some(limit.to_string()));
        stream
            .write_all(b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\n\r\n")
            .await?;
        return Ok(());
    }
    let address = match tokio::net::lookup_host(&target).await {
        Ok(mut found) => found.find(|address| is_public(address.ip())),
        Err(_) => None,
    };
    let upstream = match address {
        Some(address) => tokio::time::timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(address))
            .await
            .ok()
            .and_then(Result::ok),
        None => None,
    };
    let Some(mut upstream) = upstream else {
        let why = match address {
            Some(_) => "the host could not be reached",
            None => "the host has no public address",
        };
        log(StatusCode::BAD_GATEWAY, Some(why.to_string()));
        stream
            .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            .await?;
        return Ok(());
    };
    log(StatusCode::OK, None);
    stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    tokio::io::copy_bidirectional(&mut stream, &mut upstream).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{connect_host, is_public};

    #[test]
    fn only_addresses_out_on_the_internet_are_public() {
        for private in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.83.36.49",
            "0.0.0.0",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(!is_public(private.parse().unwrap()), "{private}");
        }
        for public in ["1.1.1.1", "140.82.121.4", "100.128.0.1", "2606:4700::1111"] {
            assert!(is_public(public.parse().unwrap()), "{public}");
        }
    }

    #[test]
    fn only_a_connect_to_the_https_port_names_a_host() {
        assert_eq!(
            connect_host("CONNECT github.com:443 HTTP/1.1\r\n\r\n"),
            Some("github.com")
        );
        assert_eq!(connect_host("CONNECT github.com:22 HTTP/1.1\r\n\r\n"), None);
        assert_eq!(connect_host("CONNECT github.com HTTP/1.1\r\n\r\n"), None);
        assert_eq!(
            connect_host("GET http://github.com/ HTTP/1.1\r\n\r\n"),
            None
        );
        assert_eq!(connect_host("CONNECT :443 HTTP/1.1\r\n\r\n"), None);
        assert_eq!(connect_host(""), None);
    }
}
