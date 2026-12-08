//! QUIC on a punched UDP socket, for transfers that can't use TCP
//! (docs/PROTOCOL.md section 4.11).
//!
//! The rest of Beam is threads and blocking I/O. This module keeps tokio and
//! quinn inside it: a [`Stream`] is one bidirectional QUIC stream behind
//! `std::io::Read` and `Write`.
//!
//! The TLS certificate is thrown away after each connection and never checked.
//! Noise inside the stream authenticates both devices, exactly as over TCP, so
//! QUIC only replaces TCP.

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{ClientConfig, Connection, Endpoint, EndpointConfig, RecvStream, SendStream, ServerConfig, TokioRuntime, TransportConfig, VarInt};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

pub const ALPN: &[u8] = b"beam02";
/// Keeps the NAT mapping open while the receiver's user decides.
const KEEP_ALIVE: Duration = Duration::from_secs(5);
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// How long the receiver waits for the sender to close after the acknowledgement.
const CLOSE_WAIT: Duration = Duration::from_secs(2);

fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("beam-quic")
            .enable_all()
            .build()
            .expect("cannot start the QUIC runtime")
    })
}

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("QUIC: {e}"))
}

fn timed_out(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, format!("{what} timed out"))
}

fn lost(e: quinn::ConnectionError) -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionReset, format!("QUIC connection lost: {e}"))
}

fn transport() -> Arc<TransportConfig> {
    let mut t = TransportConfig::default();
    t.keep_alive_interval(Some(KEEP_ALIVE));
    t.max_idle_timeout(Some(IDLE_TIMEOUT.try_into().expect("idle timeout fits")));
    // A frame is up to 4 MiB, so the windows hold a few.
    t.stream_receive_window(VarInt::from_u32(16 << 20));
    t.receive_window(VarInt::from_u32(32 << 20));
    t.send_window(32 << 20);
    Arc::new(t)
}

// rustls deprecates ring's provider for lacking post-quantum key exchange. QUIC's
// TLS protects nothing that Noise doesn't already, so that doesn't matter here,
// and aws-lc-rs would add a much larger C build.
#[allow(deprecated)]
fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn server_config() -> io::Result<ServerConfig> {
    let made = rcgen::generate_simple_self_signed(vec!["beam".into()]).map_err(other)?;
    let key = PrivatePkcs8KeyDer::from(made.signing_key.serialize_der());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(other)?
        .with_no_client_auth()
        .with_single_cert(vec![made.cert.der().clone()], key.into())
        .map_err(other)?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let mut cfg = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).map_err(other)?));
    cfg.transport_config(transport());
    Ok(cfg)
}

fn client_config() -> io::Result<ClientConfig> {
    let p = provider();
    let mut tls = rustls::ClientConfig::builder_with_provider(p.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(other)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCertificate(p)))
        .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let mut cfg = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).map_err(other)?));
    cfg.transport_config(transport());
    Ok(cfg)
}

/// Accepts any certificate, and still checks that the TLS handshake was signed
/// by the certificate presented. Noise proves who the receiver is.
#[derive(Debug)]
struct AnyCertificate(Arc<CryptoProvider>);

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn endpoint(socket: UdpSocket, server: Option<ServerConfig>) -> io::Result<Endpoint> {
    socket.set_read_timeout(None)?;
    socket.set_nonblocking(true)?;
    let _in_runtime = runtime().enter();
    Endpoint::new(EndpointConfig::default(), server, socket, Arc::new(TokioRuntime))
}

/// Sender: connects to `peer` from `socket` and opens the transfer's stream.
pub fn connect(socket: UdpSocket, peer: SocketAddr, timeout: Duration) -> io::Result<Stream> {
    let endpoint = endpoint(socket, None)?;
    let cfg = client_config()?;
    let (conn, send, recv) = runtime().block_on(async {
        let connecting = endpoint.connect_with(cfg, peer, "beam").map_err(other)?;
        let conn = tokio::time::timeout(timeout, connecting).await.map_err(|_| timed_out("QUIC handshake"))?.map_err(lost)?;
        let (send, recv) = conn.open_bi().await.map_err(lost)?;
        Ok::<_, io::Error>((conn, send, recv))
    })?;
    Ok(Stream::new(endpoint, conn, send, recv, false))
}

/// Receiver: takes one connection on `socket`, only from `peer`, and its first stream.
pub fn accept(socket: UdpSocket, peer: SocketAddr, timeout: Duration) -> io::Result<Stream> {
    let endpoint = endpoint(socket, Some(server_config()?))?;
    let accepted = runtime().block_on(async {
        tokio::time::timeout(timeout, async {
            loop {
                let incoming = endpoint.accept().await.ok_or_else(|| other("endpoint closed"))?;
                if incoming.remote_address() != peer {
                    incoming.ignore();
                    continue;
                }
                let conn = incoming.await.map_err(lost)?;
                // The sender opens the stream and writes its offer at once.
                let (send, recv) = conn.accept_bi().await.map_err(lost)?;
                return Ok::<_, io::Error>((conn, send, recv));
            }
        })
        .await
        .map_err(|_| timed_out("waiting for the QUIC connection"))?
    })?;
    let (conn, send, recv) = accepted;
    Ok(Stream::new(endpoint, conn, send, recv, true))
}

/// One bidirectional QUIC stream, with blocking reads and writes. Clones share the stream.
#[derive(Clone)]
pub struct Stream(Arc<Inner>);

struct Inner {
    endpoint: Endpoint,
    conn: Connection,
    send: Mutex<SendStream>,
    recv: Mutex<RecvStream>,
    read_timeout: Mutex<Option<Duration>>,
    /// The receiver waits for the sender to close; the sender closes.
    is_receiver: bool,
}

impl Stream {
    fn new(endpoint: Endpoint, conn: Connection, send: SendStream, recv: RecvStream, is_receiver: bool) -> Stream {
        Stream(Arc::new(Inner { endpoint, conn, send: Mutex::new(send), recv: Mutex::new(recv), read_timeout: Mutex::new(None), is_receiver }))
    }

    pub fn set_read_timeout(&self, t: Option<Duration>) {
        *self.0.read_timeout.lock().unwrap() = t;
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.0.conn.remote_address()
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let limit = *self.0.read_timeout.lock().unwrap();
        let mut recv = self.0.recv.lock().unwrap();
        runtime().block_on(async {
            let read = recv.read(buf);
            let got = match limit {
                Some(t) => tokio::time::timeout(t, read).await.map_err(|_| timed_out("reading"))?,
                None => read.await,
            };
            // None is the end of the stream.
            Ok(got.map_err(io::Error::from)?.unwrap_or(0))
        })
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut send = self.0.send.lock().unwrap();
        runtime().block_on(send.write(buf)).map_err(io::Error::from)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        let rt = runtime();
        if self.is_receiver {
            // Deliver what was written, the acknowledgement included, before closing.
            let _ = self.send.get_mut().unwrap().finish();
            rt.block_on(async {
                let _ = tokio::time::timeout(CLOSE_WAIT, self.conn.closed()).await;
            });
        }
        self.conn.close(VarInt::from_u32(0), b"");
        // Gives the endpoint a moment to send the close.
        rt.block_on(async {
            let _ = tokio::time::timeout(Duration::from_millis(300), self.endpoint.wait_idle()).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn a_stream_carries_bytes_both_ways() {
        let a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (a_addr, b_addr) = (a.local_addr().unwrap(), b.local_addr().unwrap());
        let data: Vec<u8> = (0..(8 << 20)).map(|i| (i % 251) as u8).collect();
        let expect = data.clone();
        let receiver = thread::spawn(move || {
            let mut s = accept(b, a_addr, Duration::from_secs(5)).unwrap();
            assert_eq!(s.peer_addr(), a_addr);
            let mut got = vec![0u8; expect.len()];
            s.read_exact(&mut got).unwrap();
            assert!(got == expect);
            s.write_all(b"ack").unwrap();
        });
        let mut s = connect(a, b_addr, Duration::from_secs(5)).unwrap();
        s.write_all(&data).unwrap();
        let mut ack = [0u8; 3];
        s.read_exact(&mut ack).unwrap();
        assert_eq!(&ack, b"ack");
        drop(s);
        receiver.join().unwrap();
    }

    #[test]
    fn read_timeout_and_a_stranger_are_handled() {
        let a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").unwrap();
        let stranger = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (a_addr, b_addr) = (a.local_addr().unwrap(), b.local_addr().unwrap());
        let receiver = thread::spawn(move || {
            let s = accept(b, a_addr, Duration::from_secs(5)).unwrap();
            s.set_read_timeout(Some(Duration::from_millis(200)));
            let mut buf = [0u8; 16];
            let mut r = s.clone();
            let n = r.read(&mut buf).unwrap();
            assert_eq!(&buf[..n], b"hi");
            assert_eq!(r.read(&mut buf).unwrap_err().kind(), io::ErrorKind::TimedOut);
        });
        // Someone else connects first, and is ignored.
        let s = connect(stranger, b_addr, Duration::from_millis(700));
        assert!(s.is_err(), "the receiver must only take the expected address");
        let mut s = connect(a, b_addr, Duration::from_secs(5)).unwrap();
        s.write_all(b"hi").unwrap();
        receiver.join().unwrap();
    }
}
