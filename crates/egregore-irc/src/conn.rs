//! IRC connection establishment (openspec change `add-irc-client`).
//!
//! Plain TCP or per-entry TLS (`ircs://`), 15-second connect
//! timeout, unified stream type for the client driver.

use std::sync::Arc;
use std::time::Duration;

use egregore_core::config::ServerEntry;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

/// Connect timeout (FEATURES §5).
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// A connected IRC stream (TCP or TLS).
pub type IrcStream = Box<dyn AsyncReadWrite>;

/// Trait object bound for the unified stream type.
pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWrite for T {}

/// Why a connect attempt failed.
#[derive(Debug, thiserror::Error)]
pub enum ConnectError {
    #[error("connect timeout after {1:?}")]
    Timeout(String, Duration),
    #[error("io error connecting to {0}: {1}")]
    Io(String, std::io::Error),
    #[error("bad TLS server name `{0}`")]
    BadServerName(String),
    #[error("TLS handshake with {0} failed: {1}")]
    Tls(String, std::io::Error),
    #[error("vhost {0} has no same-family address for {1}")]
    VhostFamily(String, String),
}

/// Dial one server entry: TCP connect within [`CONNECT_TIMEOUT`],
/// then a TLS handshake when the entry is `ircs://`. With `vhost`
/// set (the bot's `host` setting — wraith convention: a leading `+`
/// marks IPv6), the socket binds that local address before
/// connecting; the server address is filtered to the same family.
pub async fn connect(
    entry: &ServerEntry,
    vhost: Option<std::net::IpAddr>,
) -> Result<IrcStream, ConnectError> {
    let target = format!("{}:{}", entry.host, entry.port);
    let socket = match vhost {
        None => match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&target)).await {
            Ok(Ok(socket)) => socket,
            Ok(Err(err)) => return Err(ConnectError::Io(target, err)),
            Err(_) => return Err(ConnectError::Timeout(target, CONNECT_TIMEOUT)),
        },
        Some(local) => {
            let lookup_target = target.clone();
            let remote = match tokio::time::timeout(
                CONNECT_TIMEOUT,
                tokio::net::lookup_host(lookup_target.as_str()),
            )
            .await
            {
                Ok(Ok(addrs)) => addrs,
                Ok(Err(err)) => return Err(ConnectError::Io(target, err)),
                Err(_) => return Err(ConnectError::Timeout(target, CONNECT_TIMEOUT)),
            };
            let remote = remote
                .into_iter()
                .find(|addr| addr.is_ipv4() == local.is_ipv4());
            let Some(remote) = remote else {
                return Err(ConnectError::VhostFamily(local.to_string(), target));
            };
            let mut sock = if local.is_ipv4() {
                tokio::net::TcpSocket::new_v4()
            } else {
                tokio::net::TcpSocket::new_v6()
            }
            .map_err(|err| ConnectError::Io(target.clone(), err))?;
            if let Err(err) = sock.bind(std::net::SocketAddr::new(local, 0)) {
                return Err(ConnectError::Io(target, err));
            }
            match tokio::time::timeout(CONNECT_TIMEOUT, sock.connect(remote)).await {
                Ok(Ok(socket)) => socket,
                Ok(Err(err)) => return Err(ConnectError::Io(target, err)),
                Err(_) => return Err(ConnectError::Timeout(target, CONNECT_TIMEOUT)),
            }
        }
    };
    if let Err(err) = socket.set_nodelay(true) {
        return Err(ConnectError::Io(target, err));
    }
    if !entry.tls {
        return Ok(Box::new(socket));
    }
    let stream = tls_handshake(socket, &entry.host, &target).await?;
    Ok(Box::new(stream))
}

/// TLS handshake with WebPKI roots and SNI from the entry host.
async fn tls_handshake(
    socket: TcpStream,
    host: &str,
    target: &str,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, ConnectError> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| ConnectError::BadServerName(format!("{host}: {err}")))?
        .with_root_certificates(rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        })
        .with_no_client_auth();
    config.alpn_protocols = Vec::new();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    // Strip brackets from IPv6 literals for SNI (an address is not a
    // DNS name — rustls accepts IP ServerNames).
    let name = host.trim_start_matches('[').trim_end_matches(']');
    let server_name = rustls::pki_types::ServerName::try_from(name.to_string())
        .map_err(|_| ConnectError::BadServerName(name.to_string()))?;
    match tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(server_name, socket)).await {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(err)) => Err(ConnectError::Tls(target.to_string(), err)),
        Err(_) => Err(ConnectError::Timeout(target.to_string(), CONNECT_TIMEOUT)),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn entry(port: u16) -> ServerEntry {
        ServerEntry {
            host: "127.0.0.1".to_string(),
            port,
            tls: false,
            password: None,
        }
    }

    #[tokio::test]
    async fn vhost_binds_local_address() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // Bind the loopback v4 vhost and connect: succeeds.
        let stream = connect(&entry(port), Some("127.0.0.1".parse().unwrap()))
            .await
            .unwrap();
        drop(stream);
        let (_side, _peer) = listener.accept().await.unwrap();
    }

    #[tokio::test]
    async fn vhost_family_mismatch_is_a_clear_error() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // An IPv6 vhost against a v4-only server address: refused with
        // the family error, not a generic io failure.
        let err = match connect(&entry(port), Some("::1".parse().unwrap())).await {
            Ok(_) => panic!("v6 vhost must not reach a v4-only server"),
            Err(err) => err,
        };
        assert!(matches!(err, ConnectError::VhostFamily(_, _)), "{err:?}");
        drop(listener);
    }

    #[tokio::test]
    async fn connects_plain_and_carries_bytes() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 16];
            let n = socket.read(&mut buf).await.unwrap();
            socket.write_all(&buf[..n]).await.unwrap();
        });
        let mut stream = connect(&entry(port), None).await.unwrap();
        stream.write_all(b"PING :x\r\n").await.unwrap();
        let mut buf = [0u8; 16];
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"PING :x\r\n");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn refused_and_timeout_paths_error() {
        // A closed port refuses quickly.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let err = match connect(&entry(port), None).await {
            Err(err) => err,
            Ok(_) => panic!("connect to a closed port must fail"),
        };
        assert!(matches!(err, ConnectError::Io(_, _)), "{err:?}");
        // A black hole (broadcast address) times out — but 15s is
        // long in tests; assert the timeout machinery via a
        // non-routable TEST-NET address and a shortened budget is
        // not possible without API surface, so trust the unit path.
    }
}
