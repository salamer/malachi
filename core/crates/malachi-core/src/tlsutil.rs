use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use futures_util::stream::{FuturesUnordered, StreamExt};
use tokio::net::TcpStream;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme};

use crate::{Error, Result, bail};

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .clone()
}

#[derive(Debug)]
struct SkipServerVerify(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for SkipServerVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

pub fn client_config(skip_verify: bool, alpn: &[String]) -> Result<Arc<ClientConfig>> {
    static VERIFIED: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    static UNVERIFIED: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    let cache = if skip_verify { &UNVERIFIED } else { &VERIFIED };
    let base = if let Some(existing) = cache.get() {
        existing.clone()
    } else {
        let fresh = Arc::new(build_client_config(skip_verify)?);
        cache.get_or_init(|| fresh).clone()
    };
    if alpn.is_empty() {
        Ok(base)
    } else {
        let mut config = (*base).clone();
        config.alpn_protocols = alpn.iter().map(|item| item.as_bytes().to_vec()).collect();
        Ok(Arc::new(config))
    }
}

fn build_client_config(skip_verify: bool) -> Result<ClientConfig> {
    let provider = provider();
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|err| Error::new(format!("无法初始化 TLS：{err}")))?;
    let config = if skip_verify {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipServerVerify(provider)))
            .with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    Ok(config)
}

pub fn server_name(host: &str) -> Result<ServerName<'static>> {
    if host.is_empty() {
        bail!("SNI 为空");
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    ServerName::try_from(host.to_string()).map_err(|_| Error::new(format!("无效的服务器名 {host}")))
}

async fn host_addresses(host: &str, port: u16, ipv6: bool) -> Result<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let resolved = tokio::net::lookup_host((host, port)).await?;
    let addrs: Vec<_> = resolved
        .filter(|addr| ipv6 || addr.is_ipv4())
        .take(32)
        .collect();
    if addrs.is_empty() {
        bail!("无法解析服务器地址");
    }
    Ok(addrs)
}

pub async fn resolve_socket(host: &str, port: u16, ipv6: bool) -> Result<SocketAddr> {
    Ok(host_addresses(host, port, ipv6).await?[0])
}

pub async fn connect_host(host: &str, port: u16, ipv6: bool) -> Result<TcpStream> {
    connect_addresses(host_addresses(host, port, ipv6).await?).await
}

pub async fn connect_addresses(addrs: Vec<SocketAddr>) -> Result<TcpStream> {
    if let [only] = addrs.as_slice() {
        let stream = TcpStream::connect(*only).await?;
        let _ = stream.set_nodelay(true);
        return Ok(stream);
    }
    let mut addrs = addrs.into_iter();
    let Some(first) = addrs.next() else {
        bail!("没有可拨号地址");
    };
    let (same, other): (Vec<_>, Vec<_>) = addrs.partition(|addr| addr.is_ipv4() == first.is_ipv4());
    let mut ordered = vec![first];
    let mut same = same.into_iter();
    let mut other = other.into_iter();
    while ordered.len() < 16 {
        match (other.next(), same.next()) {
            (None, None) => break,
            (other, same) => {
                ordered.extend(other);
                ordered.extend(same);
            }
        }
    }
    let mut dial = FuturesUnordered::new();
    let mut next = ordered.into_iter();
    dial.push(TcpStream::connect(next.next().expect("first address")));
    let delay = Duration::from_millis(250);
    let mut launch = tokio::time::interval_at(tokio::time::Instant::now() + delay, delay);
    launch.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut more = true;
    let mut last = Error::new("没有可用地址");
    loop {
        tokio::select! {
            _ = launch.tick(), if more => {
                if let Some(addr) = next.next() { dial.push(TcpStream::connect(addr)); }
                else { more = false; }
            }
            Some(result) = dial.next(), if !dial.is_empty() => {
                match result {
                    Ok(stream) => {
                        let _ = stream.set_nodelay(true);
                        return Ok(stream);
                    }
                    Err(err) => {
                        last = err.into();
                        if dial.is_empty() { launch.reset_immediately(); }
                    }
                }
            }
            else => return Err(last),
        }
    }
}
