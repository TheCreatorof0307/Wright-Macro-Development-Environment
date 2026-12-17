//! Post-quantum TLS 1.3 transport for the peered mesh (State B).
//!
//! The local frame path is sealed-memfd shared memory with keyed BLAKE3 MACs;
//! it stays exactly as it is. This module exists for the one place where data
//! leaves the machine: the transport-independent delta journal in `sync_mesh`.
//!
//! Policy is enforced in one choke point inside the C shim, so no Rust caller
//! can weaken it:
//!   - TLS 1.3 floor and ceiling (TLS 1.2 and below are unrepresentable)
//!   - X25519MLKEM768 as the only group (hybrid, never classical-only)
//!   - TLS_AES_256_GCM_SHA384 / TLS_CHACHA20_POLY1305_SHA256 only
//!   - mutual authentication with a required certificate on both sides
//!   - no session tickets, therefore no PSK resumption and no 0-RTT path
//!   - post-handshake assertions on protocol, group, peer signature algorithm,
//!     cipher suite, chain validity, and a BLAKE3 SPKI pin over the peer leaf
//!
//! Identity in a mesh is the pinned public key, not a DNS name. A valid chain
//! from the private CA is necessary and not sufficient: the leaf's SPKI must
//! also match the pin provisioned for that peer.

use std::ffi::{CStr, CString};
use std::fmt;
use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::raw::{c_char, c_int, c_long, c_void};
use std::os::unix::io::IntoRawFd;
use std::time::Duration;

use crate::pq::ensure_backend;
use crate::sync_mesh::{DeltaKind, SignedDeltaEnvelope};

const ERR_CAP: usize = 512;

/// Wire tag for mesh delta frames. Domain separation, so a frame from any
/// other Wright subsystem can never be reinterpreted as a mesh delta.
pub const MESH_WIRE_TAG: &[u8] = b"wright-mesh-wire-v1";

/// Caps that keep a peer from forcing unbounded allocation: every string
/// field is capped individually, and the whole frame is capped on top.
pub const MESH_WIRE_FIELD_CAP: usize = 1 << 20;
pub const MESH_WIRE_FRAME_CAP: usize = 8 << 20;

/// Canonical wire encoding of a signed delta envelope: the domain tag, then
/// each field length-prefixed big-endian in a fixed order, then a one-byte
/// bool and an eight-byte timestamp. The encoding is injective, so two
/// distinct envelopes never produce the same bytes.
///
/// The `delta_mac` inside the envelope is NOT recomputed here; it travels as
/// it was minted by the sender's keyed MAC, and only the receiving manager's
/// channel key can validate it.
pub fn encode_delta_envelope(env: &SignedDeltaEnvelope) -> Vec<u8> {
    let mut out = Vec::with_capacity(256 + env.delta_id.len() + env.summary_json.len());
    out.extend_from_slice(MESH_WIRE_TAG);
    for field in [
        env.delta_id.as_str(),
        env.peer_id.as_str(),
        env.kind.as_str(),
        env.base_root_blake3.as_str(),
        env.target_root_blake3.as_str(),
        env.summary_json.as_str(),
        env.delta_mac.as_str(),
    ] {
        out.extend_from_slice(&(field.len() as u32).to_be_bytes());
        out.extend_from_slice(field.as_bytes());
    }
    out.push(u8::from(env.contains_raw_source));
    out.extend_from_slice(&env.created_epoch_ms.to_be_bytes());
    out
}

fn wire_string(bytes: &[u8], cur: &mut usize) -> Result<String, TlsError> {
    if *cur + 4 > bytes.len() {
        return Err(TlsError::new("mesh frame truncated in field length"));
    }
    let len = u32::from_be_bytes([bytes[*cur], bytes[*cur + 1], bytes[*cur + 2], bytes[*cur + 3]])
        as usize;
    *cur += 4;
    if len > MESH_WIRE_FIELD_CAP {
        return Err(TlsError::new("mesh frame field exceeds size cap"));
    }
    if *cur + len > bytes.len() {
        return Err(TlsError::new("mesh frame truncated in field body"));
    }
    let s = std::str::from_utf8(&bytes[*cur..*cur + len])
        .map_err(|_| TlsError::new("mesh frame field is not valid UTF-8"))?;
    *cur += len;
    Ok(s.to_owned())
}

/// Strict decode: the domain tag is required, every field must be present and
/// in order, the trailer must be exactly one bool byte plus the timestamp, and
/// nothing may remain. Anything else is refused rather than tolerated.
pub fn decode_delta_envelope(bytes: &[u8]) -> Result<SignedDeltaEnvelope, TlsError> {
    if bytes.len() > MESH_WIRE_FRAME_CAP {
        return Err(TlsError::new("mesh frame exceeds size cap"));
    }
    if bytes.len() < MESH_WIRE_TAG.len() || &bytes[..MESH_WIRE_TAG.len()] != MESH_WIRE_TAG {
        return Err(TlsError::new("mesh frame is missing its domain tag"));
    }
    let mut cur = MESH_WIRE_TAG.len();
    let delta_id = wire_string(bytes, &mut cur)?;
    let peer_id = wire_string(bytes, &mut cur)?;
    let kind_str = wire_string(bytes, &mut cur)?;
    let kind = DeltaKind::parse(&kind_str)
        .ok_or_else(|| TlsError::new("mesh frame carries an unknown delta kind"))?;
    let base_root_blake3 = wire_string(bytes, &mut cur)?;
    let target_root_blake3 = wire_string(bytes, &mut cur)?;
    let summary_json = wire_string(bytes, &mut cur)?;
    let delta_mac = wire_string(bytes, &mut cur)?;
    if cur + 9 > bytes.len() {
        return Err(TlsError::new("mesh frame truncated in trailer"));
    }
    let raw = bytes[cur];
    if raw > 1 {
        return Err(TlsError::new("mesh frame raw-source flag is not a bool byte"));
    }
    let created_epoch_ms = u64::from_be_bytes([
        bytes[cur + 1],
        bytes[cur + 2],
        bytes[cur + 3],
        bytes[cur + 4],
        bytes[cur + 5],
        bytes[cur + 6],
        bytes[cur + 7],
        bytes[cur + 8],
    ]);
    cur += 9;
    if cur != bytes.len() {
        return Err(TlsError::new("mesh frame has trailing bytes"));
    }
    Ok(SignedDeltaEnvelope {
        delta_id,
        peer_id,
        kind,
        base_root_blake3,
        target_root_blake3,
        summary_json,
        contains_raw_source: raw == 1,
        created_epoch_ms,
        delta_mac,
    })
}

#[repr(C)]
pub struct WqTlsCtx {
    _private: [u8; 0],
}

#[repr(C)]
pub struct WqTlsConn {
    _private: [u8; 0],
}

unsafe extern "C" {
    fn wright_tls_ctx_new(
        is_server: c_int,
        cert_pem: *const c_char,
        key_pem: *const c_char,
        ca_pem: *const c_char,
        peer_spki_pin_hex: *const c_char,
        out: *mut *mut WqTlsCtx,
        err: *mut c_char,
        err_cap: usize,
    ) -> c_int;
    fn wright_tls_session(
        ctx: *mut WqTlsCtx,
        fd: c_int,
        out: *mut *mut WqTlsConn,
        err: *mut c_char,
        err_cap: usize,
    ) -> c_int;
    fn wright_tls_read(conn: *mut WqTlsConn, buf: *mut c_void, len: usize) -> c_long;
    fn wright_tls_write(conn: *mut WqTlsConn, buf: *const c_void, len: usize) -> c_long;
    fn wright_tls_describe(conn: *mut WqTlsConn, out: *mut c_char, cap: usize) -> c_int;
    fn wright_tls_close(conn: *mut WqTlsConn);
    fn wright_tls_ctx_free(ctx: *mut WqTlsCtx);
    fn wright_pq_spki_pin(
        cert_pem: *const c_char,
        out_hex: *mut c_char,
        err: *mut c_char,
        err_cap: usize,
    ) -> c_int;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsError {
    message: String,
}

impl TlsError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for TlsError {}

impl From<io::Error> for TlsError {
    fn from(e: io::Error) -> Self {
        Self::new(format!("socket error: {e}"))
    }
}

fn last_error(buf: &[c_char; ERR_CAP]) -> String {
    // SAFETY: the shim NUL-terminates its error buffer.
    unsafe { CStr::from_ptr(buf.as_ptr()) }
        .to_string_lossy()
        .into_owned()
}

/// Everything a peer needs to establish the transport. The pin is mandatory:
/// a CA-valid certificate that is not the expected peer is still rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MeshTlsConfig {
    pub cert_pem: String,
    pub key_pem: String,
    pub ca_pem: String,
    pub peer_spki_pin_hex: String,
}

/// BLAKE3 digest of a certificate's SubjectPublicKeyInfo, hex encoded.
/// This is the value provisioned as `peer_spki_pin_hex` on the other side.
pub fn spki_pin_for_cert_pem(cert_pem: &str) -> Result<String, TlsError> {
    let cert = CString::new(cert_pem).map_err(|_| TlsError::new("invalid certificate PEM"))?;
    let mut out = [0 as c_char; 65];
    let mut err = [0 as c_char; ERR_CAP];
    // SAFETY: valid pointers; the shim writes at most 65 bytes including NUL.
    let rc = unsafe { wright_pq_spki_pin(cert.as_ptr(), out.as_mut_ptr(), err.as_mut_ptr(), err.len()) };
    if rc != 0 {
        return Err(TlsError::new(format!(
            "SPKI pin computation failed: {}",
            last_error(&err)
        )));
    }
    // SAFETY: the shim guarantees a NUL-terminated 64-character hex string.
    Ok(unsafe { CStr::from_ptr(out.as_ptr()) }
        .to_string_lossy()
        .into_owned())
}

fn build_ctx(is_server: bool, cfg: &MeshTlsConfig) -> Result<*mut WqTlsCtx, TlsError> {
    ensure_backend().map_err(|e| TlsError::new(e.message().to_string()))?;
    let cert = CString::new(cfg.cert_pem.as_str()).map_err(|_| TlsError::new("invalid cert PEM"))?;
    let key = CString::new(cfg.key_pem.as_str()).map_err(|_| TlsError::new("invalid key PEM"))?;
    let ca = CString::new(cfg.ca_pem.as_str()).map_err(|_| TlsError::new("invalid CA PEM"))?;
    let pin = CString::new(cfg.peer_spki_pin_hex.as_str())
        .map_err(|_| TlsError::new("invalid peer pin"))?;
    let mut out: *mut WqTlsCtx = std::ptr::null_mut();
    let mut err = [0 as c_char; ERR_CAP];
    // SAFETY: all pointers valid for the call; the shim returns an owned context.
    let rc = unsafe {
        wright_tls_ctx_new(
            if is_server { 1 } else { 0 },
            cert.as_ptr(),
            key.as_ptr(),
            ca.as_ptr(),
            pin.as_ptr(),
            &mut out,
            err.as_mut_ptr(),
            err.len(),
        )
    };
    if rc != 0 || out.is_null() {
        return Err(TlsError::new(format!(
            "TLS context rejected: {}",
            last_error(&err)
        )));
    }
    Ok(out)
}

fn session(ctx: *mut WqTlsCtx, fd: c_int) -> Result<MeshTlsConn, TlsError> {
    let mut raw: *mut WqTlsConn = std::ptr::null_mut();
    let mut err = [0 as c_char; ERR_CAP];
    // SAFETY: ctx is live for the duration of the call; fd ownership transfers
    // to the caller on failure (we close it there).
    let rc = unsafe { wright_tls_session(ctx, fd, &mut raw, err.as_mut_ptr(), err.len()) };
    if rc != 0 || raw.is_null() {
        return Err(TlsError::new(format!(
            "TLS handshake or policy check failed: {}",
            last_error(&err)
        )));
    }
    Ok(MeshTlsConn { raw })
}

/// Server side of the mesh transport. Holds a TLS context; each accepted
/// connection gets its own session.
pub struct MeshTlsServer {
    ctx: *mut WqTlsCtx,
}

// SAFETY: OpenSSL SSL_CTX is reference counted and safe to use from multiple
// threads. Each accepted connection creates its own SSL object, and no SSL
// object is ever shared across threads.
unsafe impl Send for MeshTlsServer {}
unsafe impl Sync for MeshTlsServer {}

impl MeshTlsServer {
    pub fn new(cfg: &MeshTlsConfig) -> Result<Self, TlsError> {
        Ok(Self {
            ctx: build_ctx(true, cfg)?,
        })
    }

    /// Block until a peer connects, then complete and verify the handshake.
    pub fn accept(&self, listener: &TcpListener) -> Result<MeshTlsConn, TlsError> {
        let (stream, _peer) = listener.accept()?;
        stream.set_nodelay(true).ok();
        // A peer that stalls mid-handshake must not pin this thread indefinitely.
        stream.set_read_timeout(Some(Duration::from_secs(15))).ok();
        stream.set_write_timeout(Some(Duration::from_secs(15))).ok();
        let fd = stream.into_raw_fd();
        match session(self.ctx, fd) {
            Ok(conn) => Ok(conn),
            Err(e) => {
                // SAFETY: closing the fd we own; the TLS layer did not take
                // ownership of it on failure.
                unsafe { libc::close(fd) };
                Err(e)
            }
        }
    }
}

impl Drop for MeshTlsServer {
    fn drop(&mut self) {
        // SAFETY: ctx was created by build_ctx and is owned by this struct.
        unsafe { wright_tls_ctx_free(self.ctx) };
    }
}

/// Client side of the mesh transport.
pub struct MeshTlsClient;

impl MeshTlsClient {
    pub fn connect(cfg: &MeshTlsConfig, addr: SocketAddr) -> Result<MeshTlsConn, TlsError> {
        let ctx = build_ctx(false, cfg)?;
        let stream = match TcpStream::connect_timeout(&addr, Duration::from_secs(10)) {
            Ok(s) => s,
            Err(e) => {
                // SAFETY: we own ctx and no session referenced it.
                unsafe { wright_tls_ctx_free(ctx) };
                return Err(e.into());
            }
        };
        stream.set_nodelay(true).ok();
        stream.set_read_timeout(Some(Duration::from_secs(15))).ok();
        stream.set_write_timeout(Some(Duration::from_secs(15))).ok();
        let fd = stream.into_raw_fd();
        let result = session(ctx, fd);
        // SAFETY: SSL_new took its own reference on the context, so freeing our
        // reference here is safe whether or not the handshake succeeded.
        unsafe { wright_tls_ctx_free(ctx) };
        match result {
            Ok(conn) => Ok(conn),
            Err(e) => {
                // SAFETY: closing the fd we own.
                unsafe { libc::close(fd) };
                Err(e)
            }
        }
    }
}

/// An established, already-verified TLS 1.3 session.
pub struct MeshTlsConn {
    raw: *mut WqTlsConn,
}

// SAFETY: the SSL object is not thread-safe for concurrent use, but ownership
// may move between threads. Rust's aliasing rules prevent simultaneous use
// through the same `MeshTlsConn`.
unsafe impl Send for MeshTlsConn {}

impl MeshTlsConn {
    /// Read decrypted application bytes. `Ok(0)` means the peer sent a clean
    /// TLS close_notify. Any error, including a truncated stream, is an error.
    pub fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        // SAFETY: buffer pointer and length are consistent.
        let n = unsafe { wright_tls_read(self.raw, buf.as_mut_ptr().cast(), buf.len()) };
        if n > 0 {
            Ok(n as usize)
        } else if n == 0 {
            Ok(0)
        } else {
            Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "TLS record error or truncated stream",
            ))
        }
    }

    /// Write all bytes. The shim loops over partial SSL_write results, so a
    /// successful return means every byte entered the record layer.
    pub fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        // SAFETY: buffer pointer and length are consistent.
        let n = unsafe { wright_tls_write(self.raw, buf.as_ptr().cast(), buf.len()) };
        if n as usize == buf.len() {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TLS write failed",
            ))
        }
    }

    /// `protocol|group|peer-signature-algorithm|cipher`, as negotiated and
    /// verified. Supplied so callers can record the exact posture in receipts.
    pub fn describe(&self) -> Result<String, TlsError> {
        let mut out = [0 as c_char; 128];
        // SAFETY: valid output buffer and capacity.
        let rc = unsafe { wright_tls_describe(self.raw, out.as_mut_ptr(), out.len()) };
        if rc != 0 {
            return Err(TlsError::new("TLS session description failed"));
        }
        // SAFETY: the shim NUL-terminates the description.
        Ok(unsafe { CStr::from_ptr(out.as_ptr()) }
            .to_string_lossy()
            .into_owned())
    }
}

impl Drop for MeshTlsConn {
    fn drop(&mut self) {
        // SAFETY: raw is owned by this struct and freed exactly once.
        unsafe { wright_tls_close(self.raw) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::mpsc;
    use std::sync::Arc;
    use std::thread;

    struct Pki {
        dir: PathBuf,
        ca_pem: String,
        srv_cert: String,
        srv_key: String,
        cli_cert: String,
        cli_key: String,
    }

    impl Drop for Pki {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn openssl(dir: &Path, args: &[&str]) {
        let out = Command::new("/usr/bin/openssl")
            .current_dir(dir)
            .args(args)
            .output()
            .expect("invoke openssl");
        assert!(
            out.status.success(),
            "openssl {:?} failed:\nstdout: {}\nstderr: {}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn gen_pki(tag: &str) -> Pki {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "wright-pq-tls-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create pki dir");

        openssl(&dir, &["genpkey", "-algorithm", "ML-DSA-65", "-out", "ca.key"]);
        openssl(
            &dir,
            &[
                "req", "-x509", "-new", "-key", "ca.key", "-out", "ca.crt",
                "-subj", "/CN=wright-pq-test-ca", "-days", "2",
            ],
        );
        for (name, cn, serial) in [
            ("srv", "/CN=wright-node-a", "1"),
            ("cli", "/CN=wright-node-b", "2"),
        ] {
            let key = format!("{name}.key");
            let csr = format!("{name}.csr");
            let crt = format!("{name}.crt");
            openssl(&dir, &["genpkey", "-algorithm", "ML-DSA-65", "-out", &key]);
            openssl(&dir, &["req", "-new", "-key", &key, "-subj", cn, "-out", &csr]);
            openssl(
                &dir,
                &[
                    "x509", "-req", "-in", &csr, "-CA", "ca.crt", "-CAkey", "ca.key",
                    "-set_serial", serial, "-days", "2", "-out", &crt,
                ],
            );
        }

        Pki {
            ca_pem: fs::read_to_string(dir.join("ca.crt")).unwrap(),
            srv_cert: fs::read_to_string(dir.join("srv.crt")).unwrap(),
            srv_key: fs::read_to_string(dir.join("srv.key")).unwrap(),
            cli_cert: fs::read_to_string(dir.join("cli.crt")).unwrap(),
            cli_key: fs::read_to_string(dir.join("cli.key")).unwrap(),
            dir,
        }
    }

    fn server_config(pki: &Pki) -> MeshTlsConfig {
        MeshTlsConfig {
            cert_pem: pki.srv_cert.clone(),
            key_pem: pki.srv_key.clone(),
            ca_pem: pki.ca_pem.clone(),
            peer_spki_pin_hex: spki_pin_for_cert_pem(&pki.cli_cert).expect("client pin"),
        }
    }

    fn client_config(pki: &Pki) -> MeshTlsConfig {
        MeshTlsConfig {
            cert_pem: pki.cli_cert.clone(),
            key_pem: pki.cli_key.clone(),
            ca_pem: pki.ca_pem.clone(),
            peer_spki_pin_hex: spki_pin_for_cert_pem(&pki.srv_cert).expect("server pin"),
        }
    }

    fn client_side_cli(pki: &Pki, addr: SocketAddr, extra: &[&str]) -> std::process::Output {
        let connect = format!("{addr}");
        let mut args: Vec<&str> = vec![
            "s_client", "-connect", &connect, "-CAfile", "ca.crt", "-cert", "cli.crt",
            "-key", "cli.key",
        ];
        args.extend_from_slice(extra);
        Command::new("/usr/bin/timeout")
            .arg("15")
            .arg("/usr/bin/openssl")
            .args(&args)
            .current_dir(&pki.dir)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .output()
            .expect("run s_client")
    }

    #[test]
    fn pq_mutual_tls_roundtrip() {
        let pki = gen_pki("roundtrip");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = Arc::new(MeshTlsServer::new(&server_config(&pki)).unwrap());
        let accept = {
            let server = Arc::clone(&server);
            let listener = listener.try_clone().unwrap();
            thread::spawn(move || server.accept(&listener))
        };

        let mut client = MeshTlsClient::connect(&client_config(&pki), addr).expect("client connect");
        let mut server_conn = accept.join().expect("accept thread").expect("server accept");

        let client_desc = client.describe().unwrap();
        let server_desc = server_conn.describe().unwrap();
        for desc in [&client_desc, &server_desc] {
            assert!(
                desc.starts_with("TLSv1.3|X25519MLKEM768|ML-DSA-65|"),
                "unexpected posture: {desc}"
            );
            let cipher = desc.rsplit('|').next().unwrap();
            assert!(
                cipher == "TLS_AES_256_GCM_SHA384" || cipher == "TLS_CHACHA20_POLY1305_SHA256",
                "unexpected cipher: {cipher}"
            );
        }

        client.write_all(b"delta-envelope-42").expect("client write");
        let mut buf = [0u8; 64];
        let n = server_conn.read(&mut buf).expect("server read");
        assert_eq!(&buf[..n], b"delta-envelope-42");

        server_conn.write_all(b"applied").expect("server write");
        let n = client.read(&mut buf).expect("client read");
        assert_eq!(&buf[..n], b"applied");
    }

    #[test]
    fn wrong_peer_spki_pin_is_rejected() {
        let pki = gen_pki("pin");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = Arc::new(MeshTlsServer::new(&server_config(&pki)).unwrap());
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let _ = tx.send(server.accept(&listener));
        });

        let mut cfg = client_config(&pki);
        let last = cfg.peer_spki_pin_hex.pop().unwrap();
        cfg.peer_spki_pin_hex
            .push(if last == '0' { '1' } else { '0' });
        let result = MeshTlsClient::connect(&cfg, addr);
        assert!(result.is_err(), "a mismatched SPKI pin must fail the session");
        let msg = result.err().unwrap().message().to_string();
        assert!(
            msg.contains("pin") || msg.contains("TLS"),
            "unexpected error: {msg}"
        );
        let _ = rx.recv_timeout(Duration::from_secs(5));
    }

    #[test]
    fn certificate_from_foreign_ca_is_rejected() {
        let pki = gen_pki("foreign");
        let other = gen_pki("foreign-other");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = Arc::new(MeshTlsServer::new(&server_config(&pki)).unwrap());
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let _ = tx.send(server.accept(&listener));
        });

        let mut cfg = client_config(&pki);
        cfg.ca_pem = other.ca_pem.clone();
        let result = MeshTlsClient::connect(&cfg, addr);
        assert!(result.is_err(), "a foreign CA must not be trusted");
        let _ = rx.recv_timeout(Duration::from_secs(5));
    }

    #[test]
    fn tls12_client_is_refused() {
        let pki = gen_pki("tls12");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = Arc::new(MeshTlsServer::new(&server_config(&pki)).unwrap());
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let _ = tx.send(server.accept(&listener));
        });

        let out = client_side_cli(&pki, addr, &["-tls1_2", "-quiet"]);
        let server_result = rx
            .recv_timeout(Duration::from_secs(15))
            .expect("server should finish the failed handshake");
        assert!(
            server_result.is_err(),
            "the server must refuse a TLS 1.2 client"
        );
        assert!(
            !out.status.success(),
            "the TLS 1.2 client must not complete a handshake"
        );
    }

    #[test]
    fn classical_group_client_is_refused() {
        let pki = gen_pki("group");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = Arc::new(MeshTlsServer::new(&server_config(&pki)).unwrap());
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let _ = tx.send(server.accept(&listener));
        });

        let out = client_side_cli(&pki, addr, &["-tls1_3", "-groups", "X25519", "-quiet"]);
        let server_result = rx
            .recv_timeout(Duration::from_secs(15))
            .expect("server should finish the failed handshake");
        assert!(
            server_result.is_err(),
            "the server must refuse a classical-only group offer"
        );
        assert!(
            !out.status.success(),
            "a classical-only client must not complete a handshake"
        );
    }

    #[test]
    fn plaintext_client_is_refused() {
        use std::io::Write;
        let pki = gen_pki("plain");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = Arc::new(MeshTlsServer::new(&server_config(&pki)).unwrap());
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let _ = tx.send(server.accept(&listener));
        });

        let mut raw = TcpStream::connect(addr).unwrap();
        raw.write_all(b"GET /delta HTTP/1.1\r\nHost: mesh\r\n\r\n").unwrap();
        raw.flush().unwrap();
        drop(raw);

        let server_result = rx
            .recv_timeout(Duration::from_secs(15))
            .expect("server should reject plaintext");
        assert!(
            server_result.is_err(),
            "plaintext bytes must never establish a session"
        );
    }

    fn read_frame(conn: &mut MeshTlsConn) -> Vec<u8> {
        let mut len_buf = [0u8; 4];
        let mut filled = 0;
        while filled < len_buf.len() {
            let n = conn
                .read(&mut len_buf[filled..])
                .expect("read frame length");
            assert!(n > 0, "peer closed mid-frame-length");
            filled += n;
        }
        let len = u32::from_be_bytes(len_buf) as usize;
        assert!(len <= MESH_WIRE_FRAME_CAP, "peer sent an oversized frame");
        let mut buf = vec![0u8; len];
        let mut filled = 0;
        while filled < len {
            let n = conn.read(&mut buf[filled..]).expect("read frame body");
            assert!(n > 0, "peer closed mid-frame-body");
            filled += n;
        }
        buf
    }

    #[test]
    fn pq_tls_carries_signed_delta_into_mesh_inbox() {
        use crate::maia_ir::sealed::scratch;
        use crate::sync_mesh::{
            SyncMeshManager, SyncPeerRecord, SyncState, initialize_sync_mesh_store,
        };
        use crate::vcs::blake3_hex;

        let channel_key = [0x5Au8; 32];
        let pki = gen_pki("wire");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        // Two independent journals: the sender's outbox and the receiver's inbox.
        let root_a = scratch();
        let root_b = scratch();
        let root_c = scratch();
        initialize_sync_mesh_store(&root_a).expect("provision sender sync_mesh store");
        initialize_sync_mesh_store(&root_b).expect("provision receiver sync_mesh store");
        initialize_sync_mesh_store(&root_c).expect("provision wrong-key sync_mesh store");
        let sender = SyncMeshManager::new()
            .with_channel_key(channel_key)
            .expect("sender channel key");
        let receiver = SyncMeshManager::new()
            .with_channel_key(channel_key)
            .expect("receiver channel key");
        let peer_record = SyncPeerRecord {
            peer_id: "peer-wire".into(),
            org_id: "factory".into(),
            key_fingerprint: blake3_hex(&channel_key),
            allowed_kinds: vec![DeltaKind::MerkleAstDelta],
            revoked: false,
        };
        sender
            .set_state(&root_a, SyncState::PeeredMeshStateB)
            .expect("sender state");
        sender
            .register_peer(&root_a, peer_record.clone())
            .expect("sender peer");
        receiver
            .set_state(&root_b, SyncState::PeeredMeshStateB)
            .expect("receiver state");
        receiver
            .register_peer(&root_b, peer_record.clone())
            .expect("receiver peer");

        let env = sender
            .queue_outbox_delta(
                &root_a,
                "peer-wire",
                DeltaKind::MerkleAstDelta,
                &blake3_hex(&[1u8]),
                &blake3_hex(&[2u8]),
                r#"{ "nodes": 7, "edges": 1 }"#,
                false,
            )
            .expect("queue delta");
        let frame = encode_delta_envelope(&env);

        let server = Arc::new(MeshTlsServer::new(&server_config(&pki)).expect("server ctx"));
        let accept = {
            let server = Arc::clone(&server);
            let listener = listener.try_clone().unwrap();
            thread::spawn(move || server.accept(&listener))
        };

        let mut client =
            MeshTlsClient::connect(&client_config(&pki), addr).expect("client connect");
        client
            .write_all(&(frame.len() as u32).to_be_bytes())
            .expect("write frame length");
        client.write_all(&frame).expect("write frame body");

        let mut server_conn = accept.join().expect("accept thread").expect("server accept");
        let received_frame = read_frame(&mut server_conn);
        assert_eq!(received_frame, frame, "TLS transport must be byte-exact");

        let received = decode_delta_envelope(&received_frame).expect("decode frame");
        assert_eq!(received, env, "wire framing must round-trip exactly");

        // Transport authenticity is proven by the PQ TLS channel; content
        // integrity is proven independently by the keyed MAC at ingest. A
        // single flipped MAC digit, arriving over a fully verified channel,
        // must still be refused as an integrity violation.
        let mut tampered = received.clone();
        let first = tampered.delta_mac.as_bytes()[0];
        tampered
            .delta_mac
            .replace_range(0..1, if first == b'0' { "1" } else { "0" });
        let err = receiver
            .ingest_peer_delta(&root_b, tampered)
            .expect_err("a tampered MAC must be rejected");
        assert_eq!(
            err.code, "INTEGRITY_ERROR",
            "MAC refusal must surface as an integrity error, got: {err}"
        );
        assert_eq!(
            receiver.status(&root_b).expect("status").inbox_applied,
            0,
            "a rejected delta must not enter the inbox"
        );

        // A receiver that was never provisioned with the channel key cannot
        // authenticate any delta, no matter how authentic the channel was.
        let wrong_key =
            SyncMeshManager::new().with_channel_key([9u8; 32]).expect("wrong channel key");
        wrong_key
            .set_state(&root_c, SyncState::PeeredMeshStateB)
            .expect("wrong-key state");
        wrong_key
            .register_peer(&root_c, peer_record)
            .expect("wrong-key peer");
        assert!(
            wrong_key
                .ingest_peer_delta(&root_c, received.clone())
                .is_err(),
            "an unprovisioned receiver must refuse the delta"
        );

        // The real delta applies exactly once, and the applied identity is
        // anchored by an ML-DSA-65 receipt over the batch root.
        let applied = receiver
            .ingest_peer_delta(&root_b, received)
            .expect("ingest applied delta");
        assert_eq!(applied.delta_id, env.delta_id);
        assert_eq!(
            receiver.status(&root_b).expect("status").inbox_applied,
            1
        );

        let receipt_key = crate::pq::ReceiptKey::generate().expect("ML-DSA-65 key");
        let batch = crate::pq::batch_root(&[applied.delta_id.clone()]);
        let receipt = receipt_key
            .sign("wright-mesh-batch-v1", &batch)
            .expect("sign batch receipt");
        crate::pq::verify(receipt_key.public_pem(), &receipt)
            .expect("verify batch receipt");
    }
}
