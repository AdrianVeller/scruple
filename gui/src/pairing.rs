//! Ephemeral private-LAN HTTP listener for 1-tap Phone -> PC pairing response delivery (`xslms1:r:`).
//!
//! Security properties:
//! - Only binds/advertises RFC 1918 private IPv4 addresses (`10/8`, `172.16/12`, `192.168/16`)
//!   on the default LAN pairing port `18334` ([`DEFAULT_LAN_PAIR_PORT`]), falling back to an
//!   OS-assigned ephemeral port (`>= 1024`) if busy, at path `/pair`.
//! - Strictly caps request size (headers <= 2048 B, body <= 2 MB), enforces a 5-second overall
//!   I/O deadline per connection ([`IO_TIMEOUT`]) using 250 ms read slices that also observe the
//!   cancellation flag, and a per-session request budget (rate-limited).
//! - Runs full cryptographic verification (`tag`, `network`, `session_id`,
//!   `validate_public_key_curve`, SQIsign Proof-of-Possession signature, and duplicate-key check)
//!   before accepting a response.
//! - Closes the listening socket immediately on valid match, cancel, step exit, or `Drop`;
//!   `Drop` never blocks the UI thread for more than ~400 ms.

use std::collections::HashSet;
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use scruple::crypto::PK_LEN;
use scruple::multisig_qr::{
    is_rfc1918_ipv4, validate_callback_url, LanHandoffPointer, MultisigQrMessage, PairingResponse,
};
use scruple::params::Network;

const MAX_HEADER_BYTES: usize = 2048;
/// Bounded body cap for `POST /pair` (supports v2 rotating keypool responses up to ~15,000 keys).
const MAX_BODY_BYTES: usize = 2_000_000;
/// Overall per-connection I/O deadline (strict; not a per-read idle timeout).
const IO_TIMEOUT: Duration = Duration::from_secs(5);
/// Every blocking socket read/write wakes at least this often to re-check the cancellation
/// flag and the overall deadline.
const IO_SLICE: Duration = Duration::from_millis(250);
/// Upper bound on how long `shutdown()`/`Drop` waits for a background thread before detaching
/// it, so closing a dialog never blocks the UI thread for seconds.
const DROP_JOIN_TIMEOUT: Duration = Duration::from_millis(400);
const MAX_REQUESTS_PER_SESSION: usize = 32;
/// Predictable default LAN pairing port (adjacent to Scruple RPC 18332 / P2P 18333) so users
/// who opt into LAN fast-pair on firewalled hosts only need one narrow LAN rule; falls back to
/// an OS ephemeral port (`0.0.0.0:0`) if busy.
pub const DEFAULT_LAN_PAIR_PORT: u16 = 18334;

/// Discover a local RFC 1918 private IPv4 address via non-sending UDP routing-table lookup.
/// Returns `None` if this host has no private LAN IPv4 route (e.g., offline or loopback-only).
pub fn discover_private_lan_ipv4() -> Option<Ipv4Addr> {
    let probes = [
        "192.168.0.1:9",
        "10.255.255.255:9",
        "172.16.0.1:9",
        "1.1.1.1:80",
    ];
    for target in probes {
        if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
            if sock.connect(target).is_ok() {
                if let Ok(SocketAddr::V4(local)) = sock.local_addr() {
                    let ip = *local.ip();
                    if is_rfc1918_ipv4(ip) {
                        return Some(ip);
                    }
                }
            }
        }
    }
    None
}

/// Active ephemeral LAN pairing listener bound for a single Step-2 pairing attempt.
pub struct LanPairingServer {
    callback_url: String,
    local_port: u16,
    stop: Arc<AtomicBool>,
    received: Arc<Mutex<Option<PairingResponse>>>,
    last_error: Arc<Mutex<Option<String>>>,
    handle: Option<JoinHandle<()>>,
}

impl LanPairingServer {
    /// Start a LAN listener on this host's private RFC 1918 IPv4 address, preferring the
    /// default port `18334` and falling back to an OS-assigned ephemeral port if busy.
    /// Returns `Ok(None)` cleanly if no private LAN IPv4 is found (caller omits
    /// `callback_url` and stays QR/paste-only).
    pub fn start_lan(
        network: Network,
        session_id: [u8; 8],
        initiator_pubkey: [u8; PK_LEN],
        existing_pubkeys: Vec<[u8; PK_LEN]>,
        repaint_ctx: Option<eframe::egui::Context>,
    ) -> Result<Option<Self>, String> {
        let Some(lan_ip) = discover_private_lan_ipv4() else {
            return Ok(None);
        };
        let listener = TcpListener::bind((lan_ip, DEFAULT_LAN_PAIR_PORT))
            .or_else(|_| TcpListener::bind((lan_ip, 0)))
            .map_err(|e| format!("failed to bind LAN pairing listener: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("failed to inspect listener address: {e}"))?
            .port();
        if port < 1024 {
            return Ok(None);
        }
        let callback_url = format!("http://{lan_ip}:{port}/pair");
        if validate_callback_url(&callback_url).is_err() {
            return Ok(None);
        }
        Ok(Some(Self::spawn_with_listener(
            listener,
            callback_url,
            network,
            session_id,
            initiator_pubkey,
            existing_pubkeys,
            repaint_ctx,
        )?))
    }

    fn spawn_with_listener(
        listener: TcpListener,
        callback_url: String,
        network: Network,
        session_id: [u8; 8],
        initiator_pubkey: [u8; PK_LEN],
        existing_pubkeys: Vec<[u8; PK_LEN]>,
        repaint_ctx: Option<eframe::egui::Context>,
    ) -> Result<Self, String> {
        let local_port = listener
            .local_addr()
            .map_err(|e| format!("listener local_addr: {e}"))?
            .port();
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("set_nonblocking: {e}"))?;

        let stop = Arc::new(AtomicBool::new(false));
        let received = Arc::new(Mutex::new(None));
        let last_error = Arc::new(Mutex::new(None));

        let stop_bg = Arc::clone(&stop);
        let received_bg = Arc::clone(&received);
        let err_bg = Arc::clone(&last_error);
        let existing_set: HashSet<[u8; PK_LEN]> = existing_pubkeys.into_iter().collect();

        let handle = thread::Builder::new()
            .name("scruple-lan-pair".into())
            .spawn(move || {
                let mut attempts = 0usize;
                let mut last_reject = Instant::now() - Duration::from_secs(1);

                while !stop_bg.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _peer)) => {
                            attempts += 1;
                            if attempts > MAX_REQUESTS_PER_SESSION {
                                let _ = write_http_response(
                                    stream,
                                    429,
                                    "Too Many Requests",
                                    "rate limit exceeded",
                                );
                                stop_bg.store(true, Ordering::Relaxed);
                                break;
                            }
                            if last_reject.elapsed() < Duration::from_millis(100) {
                                thread::sleep(Duration::from_millis(100));
                            }
                            match handle_pair_connection(
                                stream,
                                network,
                                &session_id,
                                &initiator_pubkey,
                                &existing_set,
                                &stop_bg,
                            ) {
                                Ok(resp) => {
                                    if let Ok(mut slot) = received_bg.lock() {
                                        *slot = Some(resp);
                                    }
                                    if let Ok(mut e) = err_bg.lock() {
                                        *e = None;
                                    }
                                    if let Some(ctx) = &repaint_ctx {
                                        ctx.request_repaint();
                                    }
                                    stop_bg.store(true, Ordering::Relaxed);
                                    break;
                                }
                                Err(msg) => {
                                    last_reject = Instant::now();
                                    if let Ok(mut e) = err_bg.lock() {
                                        *e = Some(msg);
                                    }
                                    if let Some(ctx) = &repaint_ctx {
                                        ctx.request_repaint();
                                    }
                                }
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(25));
                        }
                        Err(_) => {
                            break;
                        }
                    }
                }
            })
            .map_err(|e| format!("spawn LAN pairing thread: {e}"))?;

        Ok(Self {
            callback_url,
            local_port,
            stop,
            received,
            last_error,
            handle: Some(handle),
        })
    }

    pub fn callback_url(&self) -> &str {
        &self.callback_url
    }

    #[allow(dead_code)]
    pub fn local_port(&self) -> u16 {
        self.local_port
    }

    /// Take the cryptographically verified `PairingResponse` if one has arrived.
    pub fn take_response(&self) -> Option<PairingResponse> {
        self.received.lock().ok().and_then(|mut g| g.take())
    }

    /// Inspect the last rejected LAN request error (if any) for user feedback.
    pub fn last_error(&self) -> Option<String> {
        self.last_error.lock().ok().and_then(|g| g.clone())
    }

    /// Signal the background listener to stop and close its socket promptly.
    ///
    /// Waits at most [`DROP_JOIN_TIMEOUT`] for the listener thread (which observes `stop`
    /// within one [`IO_SLICE`]); if it is still busy it is detached rather than blocking.
    pub fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            join_bounded(h, DROP_JOIN_TIMEOUT);
        }
    }
}

impl Drop for LanPairingServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Join `handle` if it finishes within `timeout`; otherwise detach it. Returns `true` if joined.
fn join_bounded(handle: JoinHandle<()>, timeout: Duration) -> bool {
    let start = Instant::now();
    while !handle.is_finished() {
        if start.elapsed() >= timeout {
            return false;
        }
        thread::sleep(Duration::from_millis(5));
    }
    let _ = handle.join();
    true
}

/// Outcome of one deadline-bounded read.
enum SliceRead {
    Data(usize),
    Eof,
    TimedOut,
    Cancelled,
    Failed(std::io::Error),
}

/// Read into `buf`, waking every [`IO_SLICE`] to check `stop` and the overall `deadline`, so a
/// slow-dripping peer can never hold the connection past `deadline` (+ one slice at most).
fn read_with_deadline(
    stream: &mut TcpStream,
    buf: &mut [u8],
    deadline: Instant,
    stop: Option<&AtomicBool>,
) -> SliceRead {
    loop {
        if stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
            return SliceRead::Cancelled;
        }
        let now = Instant::now();
        if now >= deadline {
            return SliceRead::TimedOut;
        }
        let slice = (deadline - now).clamp(Duration::from_millis(1), IO_SLICE);
        let _ = stream.set_read_timeout(Some(slice));
        match stream.read(buf) {
            Ok(0) => return SliceRead::Eof,
            Ok(n) => return SliceRead::Data(n),
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => return SliceRead::Failed(e),
        }
    }
}

/// `write_all` bounded by an overall `deadline` (checked every [`IO_SLICE`]) and `stop`.
fn write_all_with_deadline(
    stream: &mut TcpStream,
    data: &[u8],
    deadline: Instant,
    stop: Option<&AtomicBool>,
) -> std::io::Result<()> {
    let mut off = 0usize;
    while off < data.len() {
        if stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
            return Err(std::io::Error::new(ErrorKind::Interrupted, "cancelled"));
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(std::io::Error::new(
                ErrorKind::TimedOut,
                "write deadline exceeded",
            ));
        }
        let slice = (deadline - now).clamp(Duration::from_millis(1), IO_SLICE);
        let _ = stream.set_write_timeout(Some(slice));
        match stream.write(&data[off..]) {
            Ok(0) => return Err(std::io::Error::new(ErrorKind::WriteZero, "socket closed")),
            Ok(n) => off += n,
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    stream.flush()
}

fn write_http_response(
    stream: TcpStream,
    status: u16,
    reason: &str,
    body: &str,
) -> std::io::Result<()> {
    write_http_response_until(
        stream,
        status,
        reason,
        body,
        Instant::now() + IO_TIMEOUT,
        None,
    )
}

fn write_http_response_until(
    mut stream: TcpStream,
    status: u16,
    reason: &str,
    body: &str,
    deadline: Instant,
    stop: Option<&AtomicBool>,
) -> std::io::Result<()> {
    let _ = stream.set_nonblocking(false);
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    write_all_with_deadline(&mut stream, resp.as_bytes(), deadline, stop)
}

fn handle_pair_connection(
    stream: TcpStream,
    expected_network: Network,
    expected_session_id: &[u8; 8],
    initiator_pubkey: &[u8; PK_LEN],
    existing_pubkeys: &HashSet<[u8; PK_LEN]>,
    stop: &AtomicBool,
) -> Result<PairingResponse, String> {
    handle_pair_connection_with_timeout(
        stream,
        expected_network,
        expected_session_id,
        initiator_pubkey,
        existing_pubkeys,
        stop,
        IO_TIMEOUT,
    )
}

fn handle_pair_connection_with_timeout(
    mut stream: TcpStream,
    expected_network: Network,
    expected_session_id: &[u8; 8],
    initiator_pubkey: &[u8; PK_LEN],
    existing_pubkeys: &HashSet<[u8; PK_LEN]>,
    stop: &AtomicBool,
    io_timeout: Duration,
) -> Result<PairingResponse, String> {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_write_timeout(Some(IO_SLICE));

    let deadline = Instant::now() + io_timeout;
    let mut raw = Vec::with_capacity(512);
    let mut buf = [0u8; 4096];
    let header_end = loop {
        let n = match read_with_deadline(&mut stream, &mut buf, deadline, Some(stop)) {
            SliceRead::Data(n) => n,
            SliceRead::Eof => {
                let _ = write_http_response(stream, 400, "Bad Request", "empty request");
                return Err("empty LAN pairing request".into());
            }
            SliceRead::TimedOut => {
                let _ = write_http_response(stream, 408, "Request Timeout", "timeout");
                return Err("LAN pairing request timed out".into());
            }
            SliceRead::Cancelled => return Err("LAN pairing cancelled".into()),
            SliceRead::Failed(_) => {
                let _ = write_http_response(stream, 408, "Request Timeout", "read timeout");
                return Err("LAN pairing read timed out".into());
            }
        };
        raw.extend_from_slice(&buf[..n]);
        if let Some(idx) = find_header_end(&raw) {
            break idx;
        }
        if raw.len() > MAX_HEADER_BYTES {
            let _ = write_http_response(stream, 431, "Headers Too Large", "headers too large");
            return Err("LAN pairing headers too large".into());
        }
    };

    let header_bytes = &raw[..header_end];
    let header_str = match std::str::from_utf8(header_bytes) {
        Ok(s) => s,
        Err(_) => {
            let _ = write_http_response(stream, 400, "Bad Request", "invalid header encoding");
            return Err("invalid HTTP headers".into());
        }
    };

    let mut lines = header_str.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    if method != "POST" {
        let _ = write_http_response(stream, 405, "Method Not Allowed", "expected POST");
        return Err(format!("unexpected HTTP method {method:?}"));
    }
    if path != "/pair" {
        let _ = write_http_response(stream, 404, "Not Found", "expected /pair");
        return Err(format!("unexpected HTTP path {path:?}"));
    }

    let mut content_length: Option<usize> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                match v.trim().parse::<usize>() {
                    Ok(len) => content_length = Some(len),
                    Err(_) => {
                        let _ = write_http_response(
                            stream,
                            400,
                            "Bad Request",
                            "invalid content-length",
                        );
                        return Err("invalid Content-Length".into());
                    }
                }
            }
        }
    }

    let body_len = match content_length {
        Some(0) => {
            let _ = write_http_response(stream, 400, "Bad Request", "empty body");
            return Err("empty pairing body".into());
        }
        Some(len) if len <= MAX_BODY_BYTES => len,
        Some(_) => {
            let _ =
                write_http_response(stream, 413, "Payload Too Large", "body exceeds size limit");
            return Err("pairing payload too large".into());
        }
        None => {
            let _ = write_http_response(stream, 411, "Length Required", "missing content-length");
            return Err("missing Content-Length header".into());
        }
    };

    let mut body = raw[header_end + 4..].to_vec();
    if body.len() > body_len {
        body.truncate(body_len);
    }
    while body.len() < body_len {
        let want = (body_len - body.len()).min(buf.len());
        let n = match read_with_deadline(&mut stream, &mut buf[..want], deadline, Some(stop)) {
            SliceRead::Data(n) => n,
            SliceRead::Eof => {
                let _ = write_http_response(stream, 400, "Bad Request", "truncated body");
                return Err("truncated pairing body".into());
            }
            SliceRead::TimedOut => {
                let _ = write_http_response(stream, 408, "Request Timeout", "body timeout");
                return Err("LAN pairing body timed out".into());
            }
            SliceRead::Cancelled => return Err("LAN pairing cancelled".into()),
            SliceRead::Failed(_) => {
                let _ = write_http_response(stream, 408, "Request Timeout", "body read timeout");
                return Err("LAN pairing body timed out".into());
            }
        };
        body.extend_from_slice(&buf[..n]);
    }

    let body_str = match std::str::from_utf8(&body) {
        Ok(s) => s.trim(),
        Err(_) => {
            let _ = write_http_response(stream, 400, "Bad Request", "invalid UTF-8 body");
            return Err("invalid UTF-8 in pairing payload".into());
        }
    };

    let msg = match MultisigQrMessage::decode(body_str) {
        Ok(m) => m,
        Err(e) => {
            let _ = write_http_response(stream, 400, "Bad Request", "invalid xslms1 payload");
            return Err(format!("invalid pairing payload: {e}"));
        }
    };

    let resp = match msg {
        MultisigQrMessage::Response(r) => r,
        _ => {
            let _ = write_http_response(stream, 400, "Bad Request", "expected xslms1:r response");
            return Err("received wrong QR message type (expected phone response)".into());
        }
    };

    if let Err(e) = resp.verify_for_session(expected_network, expected_session_id, initiator_pubkey)
    {
        let _ = write_http_response(stream, 400, "Bad Request", "verification failed");
        return Err(format!("phone pairing verification failed: {e}"));
    }

    if existing_pubkeys.contains(&resp.cosigner_pubkey) {
        let _ = write_http_response(stream, 409, "Conflict", "duplicate cosigner key");
        return Err("that device key is already part of this vault".into());
    }

    let _ = write_http_response(stream, 200, "OK", "OK");
    Ok(resp)
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Ephemeral private-LAN HTTP server for Step-4 Final Vault sync (`GET /vault?session=<16-hex>`).
///
/// Serves ONLY the encoded public `xslms1:v:...` Final Vault payload (zero secrets) to devices
/// presenting the exact matching 8-byte `session_id`, allowing a 500-address rotating vault to
/// sync from Desktop to Phone over local Wi-Fi in ~20ms. Shuts down cleanly on `Drop`.
pub struct LanVaultSyncServer {
    vault_url: String,
    stop: Arc<AtomicBool>,
    served_count: Arc<std::sync::atomic::AtomicUsize>,
    handle: Option<JoinHandle<()>>,
}

impl LanVaultSyncServer {
    pub fn start_lan(
        session_id: [u8; 8],
        final_vault_encoded: String,
        repaint_ctx: Option<eframe::egui::Context>,
    ) -> Result<Option<Self>, String> {
        let Some(lan_ip) = discover_private_lan_ipv4() else {
            return Ok(None);
        };
        let listener = TcpListener::bind((lan_ip, DEFAULT_LAN_PAIR_PORT))
            .or_else(|_| TcpListener::bind((lan_ip, 0)))
            .map_err(|e| format!("failed to bind LAN vault sync listener: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("failed to inspect listener address: {e}"))?
            .port();
        if port < 1024 {
            return Ok(None);
        }
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("set_nonblocking: {e}"))?;

        let sess_hex = hex::encode(session_id);
        let expected_path = format!("/vault?session={sess_hex}");
        let vault_url = format!("http://{lan_ip}:{port}{expected_path}");
        let stop = Arc::new(AtomicBool::new(false));
        let served_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let stop_bg = Arc::clone(&stop);
        let served_bg = Arc::clone(&served_count);

        let handle = thread::Builder::new()
            .name("scruple-lan-vault-sync".into())
            .spawn(move || {
                let mut bad_requests = 0usize;
                let mut window_start = Instant::now();
                while !stop_bg.load(Ordering::Relaxed) {
                    if window_start.elapsed() >= Duration::from_secs(10) {
                        bad_requests = 0;
                        window_start = Instant::now();
                    }
                    match listener.accept() {
                        Ok((mut stream, _peer)) => {
                            if bad_requests >= 32 {
                                let _ = write_http_response(
                                    stream,
                                    429,
                                    "Too Many Requests",
                                    "rate limit exceeded, retry shortly",
                                );
                                thread::sleep(Duration::from_millis(100));
                                continue;
                            }
                            let _ = stream.set_nonblocking(false);
                            let conn_deadline = Instant::now() + IO_TIMEOUT;
                            let mut buf = [0u8; 1024];
                            let n = match read_with_deadline(
                                &mut stream,
                                &mut buf,
                                conn_deadline,
                                Some(&stop_bg),
                            ) {
                                SliceRead::Data(n) => n,
                                SliceRead::Cancelled => break,
                                SliceRead::Eof | SliceRead::TimedOut | SliceRead::Failed(_) => 0,
                            };
                            if n == 0 {
                                bad_requests += 1;
                                continue;
                            }
                            let head = String::from_utf8_lossy(&buf[..n]);
                            let first_line = head.lines().next().unwrap_or("");
                            let mut parts = first_line.split_whitespace();
                            let method = parts.next().unwrap_or("");
                            let path = parts.next().unwrap_or("");
                            if method == "GET" && path.eq_ignore_ascii_case(&expected_path) {
                                if write_http_response_until(
                                    stream,
                                    200,
                                    "OK",
                                    &final_vault_encoded,
                                    conn_deadline,
                                    Some(&stop_bg),
                                )
                                .is_ok()
                                {
                                    served_bg.fetch_add(1, Ordering::Relaxed);
                                    if let Some(ctx) = &repaint_ctx {
                                        ctx.request_repaint();
                                    }
                                }
                            } else {
                                bad_requests += 1;
                                let _ = write_http_response(stream, 404, "Not Found", "not found");
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(25));
                        }
                        Err(_) => break,
                    }
                }
            })
            .map_err(|e| format!("spawn LAN vault sync thread: {e}"))?;

        Ok(Some(Self {
            vault_url,
            stop,
            served_count,
            handle: Some(handle),
        }))
    }

    pub fn vault_url(&self) -> &str {
        &self.vault_url
    }

    pub fn served_count(&self) -> usize {
        self.served_count.load(Ordering::Relaxed)
    }

    pub fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            join_bounded(h, DROP_JOIN_TIMEOUT);
        }
    }
}

impl Drop for LanVaultSyncServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Background worker performing the outbound HTTP `GET /response?session=<16hex>` to a
/// phone's ephemeral LAN pairing server (PC -> Phone, so zero PC firewall rules are needed),
/// entirely off the UI thread.
/// The UI polls [`PhoneFetchJob::try_take`] each frame; dropping the job cancels it without
/// blocking (the worker observes the stop flag within one [`IO_SLICE`]).
pub struct PhoneFetchJob {
    pub ptr: LanHandoffPointer,
    stop: Arc<AtomicBool>,
    rx: mpsc::Receiver<Result<String, String>>,
}

impl PhoneFetchJob {
    pub fn spawn(
        ptr: LanHandoffPointer,
        repaint_ctx: Option<eframe::egui::Context>,
    ) -> Result<Self, String> {
        if !is_rfc1918_ipv4(ptr.ip) || ptr.port < 1024 {
            return Err("Refusing to connect to non-private-LAN phone address".into());
        }
        let addr = SocketAddr::from((ptr.ip, ptr.port));
        Self::spawn_addr(ptr, addr, repaint_ctx)
    }

    fn spawn_addr(
        ptr: LanHandoffPointer,
        addr: SocketAddr,
        repaint_ctx: Option<eframe::egui::Context>,
    ) -> Result<Self, String> {
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        let stop_bg = Arc::clone(&stop);
        let session_id = ptr.session_id;
        thread::Builder::new()
            .name("scruple-lan-phone-fetch".into())
            .spawn(move || {
                let res = fetch_response_from_addr(addr, &session_id, Some(&stop_bg));
                if !stop_bg.load(Ordering::Relaxed) {
                    let _ = tx.send(res);
                    if let Some(ctx) = &repaint_ctx {
                        ctx.request_repaint();
                    }
                }
            })
            .map_err(|e| format!("spawn phone fetch thread: {e}"))?;
        Ok(Self { ptr, stop, rx })
    }

    /// Non-blocking poll: `None` while still in flight, `Some(result)` once finished.
    pub fn try_take(&self) -> Option<Result<String, String>> {
        match self.rx.try_recv() {
            Ok(res) => Some(res),
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => {
                Some(Err("Phone Wi-Fi fetch worker stopped unexpectedly".into()))
            }
        }
    }
}

impl Drop for PhoneFetchJob {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn fetch_response_from_addr(
    addr: SocketAddr,
    session_id: &[u8; 8],
    stop: Option<&AtomicBool>,
) -> Result<String, String> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(4)).map_err(|e| {
        format!("Could not reach phone at {addr} over Wi-Fi ({e}). Ensure both devices are on the same Wi-Fi network.")
    })?;
    let deadline = Instant::now() + IO_TIMEOUT;

    let sess_hex = hex::encode(session_id);
    let req = format!(
        "GET /response?session={sess_hex} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    );
    write_all_with_deadline(&mut stream, req.as_bytes(), deadline, stop)
        .map_err(|e| format!("Failed sending request to phone: {e}"))?;

    let (status, body) = read_http_response(&mut stream, MAX_BODY_BYTES, deadline, stop)?;
    if status != 200 {
        let preview = body.trim();
        return Err(if preview.is_empty() {
            format!("Phone returned HTTP {status}")
        } else {
            format!("Phone rejected request (HTTP {status}): {preview}")
        });
    }
    let trimmed = body.trim().to_string();
    if !trimmed.to_ascii_lowercase().starts_with("xslms1:r:") {
        return Err("Phone did not return a valid xslms1:r: pairing response".into());
    }
    Ok(trimmed)
}

/// Outbound HTTP `POST /vault?session=<16hex>` pushing the Step-4 Final Vault (`xslms1:v:...`)
/// directly to the phone's waiting ephemeral LAN server (zero firewall rules, zero Step-4 QR scan!).
pub fn push_final_vault_to_phone(ptr: &LanHandoffPointer, final_qr: &str) -> Result<(), String> {
    if !is_rfc1918_ipv4(ptr.ip) || ptr.port < 1024 {
        return Err("Refusing to push vault to non-private-LAN phone address".into());
    }
    push_final_vault_to_addr(
        SocketAddr::from((ptr.ip, ptr.port)),
        &ptr.session_id,
        final_qr,
    )
}

fn push_final_vault_to_addr(
    addr: SocketAddr,
    session_id: &[u8; 8],
    final_qr: &str,
) -> Result<(), String> {
    let trimmed = final_qr.trim();
    if !trimmed.to_ascii_lowercase().starts_with("xslms1:v:") {
        return Err("Expected xslms1:v: final vault payload".into());
    }
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(4))
        .map_err(|e| format!("Could not reach phone at {addr} ({e})"))?;
    let deadline = Instant::now() + IO_TIMEOUT;

    let sess_hex = hex::encode(session_id);
    let mut payload = Vec::with_capacity(256 + trimmed.len());
    payload.extend_from_slice(
        format!(
            "POST /vault?session={sess_hex} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            trimmed.len()
        )
        .as_bytes(),
    );
    payload.extend_from_slice(trimmed.as_bytes());
    write_all_with_deadline(&mut stream, &payload, deadline, None)
        .map_err(|e| format!("Failed sending Final Vault to phone: {e}"))?;

    let (status, body) = read_http_response(&mut stream, 4096, deadline, None)?;
    if status != 200 {
        return Err(format!(
            "Phone rejected Final Vault push (HTTP {status}): {}",
            body.trim()
        ));
    }
    Ok(())
}

/// Read a phone's HTTP response, strictly bounded by the overall `deadline` (checked every
/// [`IO_SLICE`]) and `stop`, so a trickling peer cannot hold the worker indefinitely.
fn read_http_response(
    stream: &mut TcpStream,
    max_body: usize,
    deadline: Instant,
    stop: Option<&AtomicBool>,
) -> Result<(u16, String), String> {
    let mut raw = Vec::with_capacity(4096);
    let mut tmp = [0u8; 8192];
    let header_end = loop {
        let n = match read_with_deadline(stream, &mut tmp, deadline, stop) {
            SliceRead::Data(n) => n,
            SliceRead::Eof => {
                return Err("Phone closed connection before HTTP headers completed".into());
            }
            SliceRead::TimedOut => return Err("Timed out waiting for phone response".into()),
            SliceRead::Cancelled => return Err("Phone request cancelled".into()),
            SliceRead::Failed(e) => return Err(format!("Failed reading phone response: {e}")),
        };
        let scan_from = raw.len().saturating_sub(3);
        raw.extend_from_slice(&tmp[..n]);
        if let Some(pos) = raw[scan_from..].windows(4).position(|w| w == b"\r\n\r\n") {
            break scan_from + pos + 4;
        }
        if raw.len() > MAX_HEADER_BYTES {
            return Err("Phone HTTP response headers exceeded limit".into());
        }
    };
    let head_str = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| "Phone HTTP headers were not valid UTF-8".to_string())?;
    let status_line = head_str
        .lines()
        .next()
        .ok_or_else(|| "Empty HTTP status line from phone".to_string())?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("Malformed HTTP status line from phone: {status_line}"))?;

    let mut content_length: Option<usize> = None;
    for line in head_str.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse::<usize>().ok();
            }
        }
    }
    if let Some(cl) = content_length {
        if cl > max_body {
            return Err(format!(
                "Phone response body {cl} bytes exceeds max {max_body}"
            ));
        }
    }

    let mut body = raw[header_end..].to_vec();
    if body.len() > max_body && content_length.is_none() {
        return Err(format!("Phone response body exceeded max {max_body} bytes"));
    }
    loop {
        if let Some(cl) = content_length {
            if body.len() >= cl {
                body.truncate(cl);
                break;
            }
        }
        match read_with_deadline(stream, &mut tmp, deadline, stop) {
            SliceRead::Eof => break,
            SliceRead::Data(n) => {
                if body.len() + n > max_body {
                    return Err(format!("Phone response body exceeded max {max_body} bytes"));
                }
                body.extend_from_slice(&tmp[..n]);
            }
            SliceRead::TimedOut => {
                return Err("Timed out reading phone response body".into());
            }
            SliceRead::Cancelled => return Err("Phone request cancelled".into()),
            SliceRead::Failed(e) => return Err(format!("Error reading phone response body: {e}")),
        }
    }
    let body_str = String::from_utf8(body)
        .map_err(|_| "Phone response body was not valid UTF-8".to_string())?;
    Ok((status, body_str))
}

#[cfg(test)]
mod tests {
    use super::*;
    use scruple::crypto::generate_keypair_from_seed;
    use scruple::multisig_qr::CosignerRole;

    fn send_raw_http(port: u16, req: &str) -> String {
        let mut s = TcpStream::connect(("127.0.0.1", port)).expect("connect");
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        s.flush().unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    }

    #[test]
    fn lan_pairing_server_rejects_bad_and_accepts_valid_then_closes() {
        let (pc_pk, _) = generate_keypair_from_seed([0x11u8; 32]);
        let (phone_pk, phone_sk) = generate_keypair_from_seed([0x22u8; 32]);
        let session_id = [1, 2, 3, 4, 5, 6, 7, 8];

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = LanPairingServer::spawn_with_listener(
            listener,
            format!("http://192.168.1.50:{port}/pair"),
            Network::Mainnet,
            session_id,
            pc_pk,
            vec![pc_pk],
            None,
        )
        .unwrap();

        // 1. Wrong path -> 404
        let r404 = send_raw_http(port, "POST /wrong HTTP/1.1\r\nContent-Length: 2\r\n\r\nhi");
        assert!(r404.starts_with("HTTP/1.1 404"));

        // 2. Oversized payload -> 413
        let r413 = send_raw_http(
            port,
            "POST /pair HTTP/1.1\r\nContent-Length: 3000000\r\n\r\nhi",
        );
        assert!(r413.starts_with("HTTP/1.1 413"));

        // 3. Wrong session_id -> 400
        let wrong_resp = PairingResponse::create_signed(
            Network::Mainnet,
            [9; 8],
            &pc_pk,
            CosignerRole::Phone,
            "My Phone".into(),
            phone_pk,
            &phone_sk,
        )
        .unwrap()
        .encode()
        .unwrap();
        let r400 = send_raw_http(
            port,
            &format!(
                "POST /pair HTTP/1.1\r\nContent-Length: {}\r\n\r\n{}",
                wrong_resp.len(),
                wrong_resp
            ),
        );
        assert!(r400.starts_with("HTTP/1.1 400"));
        assert!(server.take_response().is_none());

        // 4. Valid signed response -> 200 OK and delivers response
        let valid = PairingResponse::create_signed(
            Network::Mainnet,
            session_id,
            &pc_pk,
            CosignerRole::Phone,
            "My Phone".into(),
            phone_pk,
            &phone_sk,
        )
        .unwrap();
        let valid_str = valid.encode().unwrap();
        let r200 = send_raw_http(
            port,
            &format!(
                "POST /pair HTTP/1.1\r\nContent-Length: {}\r\n\r\n{}",
                valid_str.len(),
                valid_str
            ),
        );
        assert!(r200.starts_with("HTTP/1.1 200 OK"));

        // Wait briefly for slot propagation
        let mut got = None;
        for _ in 0..20 {
            if let Some(r) = server.take_response() {
                got = Some(r);
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(got.expect("received valid response"), valid);

        // 5. Listener closed immediately after valid match
        thread::sleep(Duration::from_millis(50));
        assert!(TcpStream::connect(("127.0.0.1", port)).is_err());
    }

    #[test]
    fn outbound_phone_handoff_fetch_and_push_roundtrip() {
        let session_id = [0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44];
        let sess_hex = hex::encode(session_id);
        let fake_resp = "xslms1:r:FAKEPAYLOADFORHANDOFFTEST1234567890";
        let fake_final = "xslms1:v:FAKEFINALVAULTFORHANDOFFTEST1234567890";

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let received_vault = Arc::new(Mutex::new(None::<String>));
        let received_bg = Arc::clone(&received_vault);

        let srv = thread::spawn(move || {
            // Serve 1 GET /response and 1 POST /vault
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    let n = stream.read(&mut buf).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&raw[..pos + 4]);
                        let cl = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim()
                                    .eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())?
                            })
                            .unwrap_or(0);
                        if raw.len() >= pos + 4 + cl {
                            break;
                        }
                    }
                }
                let req = String::from_utf8_lossy(&raw).to_string();
                if req.starts_with(&format!("GET /response?session={sess_hex} ")) {
                    write_http_response(stream, 200, "OK", fake_resp).unwrap();
                } else if req.starts_with(&format!("POST /vault?session={sess_hex} ")) {
                    let body = req.split_once("\r\n\r\n").unwrap().1.trim().to_string();
                    *received_bg.lock().unwrap() = Some(body);
                    write_http_response(stream, 200, "OK", "ok").unwrap();
                } else {
                    write_http_response(stream, 404, "Not Found", "bad path").unwrap();
                }
            }
        });

        let got = fetch_response_from_addr(addr, &session_id, None).expect("fetch response");
        assert_eq!(got, fake_resp);
        push_final_vault_to_addr(addr, &session_id, fake_final).expect("push final vault");
        srv.join().unwrap();
        assert_eq!(received_vault.lock().unwrap().as_deref(), Some(fake_final));
    }

    fn handoff_ptr(addr: SocketAddr, session_id: [u8; 8]) -> LanHandoffPointer {
        let SocketAddr::V4(v4) = addr else {
            panic!("expected IPv4 test address");
        };
        LanHandoffPointer {
            ip: *v4.ip(),
            port: v4.port(),
            session_id,
        }
    }

    #[test]
    fn sec25_slow_drip_request_aborts_at_io_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let done = Arc::new(AtomicBool::new(false));
        let done_c = Arc::clone(&done);
        // Client drips one header byte every 50 ms and never finishes the request.
        let client = thread::spawn(move || {
            let mut s = TcpStream::connect(addr).unwrap();
            for b in b"POST /pair HTTP/1.1\r\nX-Slow: ".iter().cycle() {
                if done_c.load(Ordering::Relaxed) || s.write_all(&[*b]).is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
        });
        let (stream, _) = listener.accept().unwrap();
        let stop = AtomicBool::new(false);
        let timeout = Duration::from_millis(600);
        let started = Instant::now();
        let res = handle_pair_connection_with_timeout(
            stream,
            Network::Mainnet,
            &[0u8; 8],
            &[0u8; PK_LEN],
            &HashSet::new(),
            &stop,
            timeout,
        );
        let elapsed = started.elapsed();
        done.store(true, Ordering::Relaxed);
        let _ = client.join();
        let err = res.unwrap_err();
        assert!(err.contains("timed out"), "err={err}");
        assert!(elapsed >= timeout, "aborted early: {elapsed:?}");
        assert!(
            elapsed < timeout + IO_SLICE + Duration::from_millis(150),
            "deadline overshoot: {elapsed:?}"
        );
    }

    #[test]
    fn sec25_stop_flag_aborts_idle_connection_within_one_slice() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let _idle_client = TcpStream::connect(addr).unwrap();
        let (stream, _) = listener.accept().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);
        let setter = thread::spawn(move || {
            thread::sleep(Duration::from_millis(100));
            stop_c.store(true, Ordering::Relaxed);
        });
        let started = Instant::now();
        let res = handle_pair_connection_with_timeout(
            stream,
            Network::Mainnet,
            &[0u8; 8],
            &[0u8; PK_LEN],
            &HashSet::new(),
            &stop,
            IO_TIMEOUT,
        );
        setter.join().unwrap();
        assert!(res.unwrap_err().contains("cancelled"));
        assert!(
            started.elapsed() < Duration::from_millis(100) + IO_SLICE + Duration::from_millis(150)
        );
    }

    #[test]
    fn sec25_server_drop_returns_promptly_with_stalled_client() {
        let (pc_pk, _) = generate_keypair_from_seed([0x33u8; 32]);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = LanPairingServer::spawn_with_listener(
            listener,
            format!("http://192.168.1.50:{port}/pair"),
            Network::Mainnet,
            [7u8; 8],
            pc_pk,
            vec![pc_pk],
            None,
        )
        .unwrap();
        // Stalled client: sends a partial request and then goes silent, pinning the handler.
        let mut stalled = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stalled.write_all(b"POST /pair HTTP/1.1\r\n").unwrap();
        thread::sleep(Duration::from_millis(150));

        let started = Instant::now();
        drop(server);
        let elapsed = started.elapsed();
        assert!(
            elapsed <= Duration::from_millis(500),
            "drop blocked for {elapsed:?}"
        );
    }

    #[test]
    fn sec25_client_read_aborts_trickling_phone_at_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let done = Arc::new(AtomicBool::new(false));
        let done_c = Arc::clone(&done);
        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\nx");
            while !done_c.load(Ordering::Relaxed) {
                if s.write_all(b"x").is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(40));
            }
        });
        let mut stream = TcpStream::connect(addr).unwrap();
        let started = Instant::now();
        let deadline = started + Duration::from_millis(600);
        let res = read_http_response(&mut stream, MAX_BODY_BYTES, deadline, None);
        let elapsed = started.elapsed();
        done.store(true, Ordering::Relaxed);
        let _ = srv.join();
        assert!(res.unwrap_err().contains("Timed out"));
        assert!(
            elapsed < Duration::from_millis(600) + IO_SLICE + Duration::from_millis(150),
            "trickle exceeded deadline: {elapsed:?}"
        );
    }

    #[test]
    fn sec25_phone_fetch_job_runs_off_thread_and_drop_never_blocks() {
        let session_id = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
        let fake_resp = "xslms1:r:BACKGROUNDFETCHTESTPAYLOAD";

        // 1. Successful background fetch.
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            write_http_response(s, 200, "OK", fake_resp).unwrap();
        });
        let job =
            PhoneFetchJob::spawn_addr(handoff_ptr(addr, session_id), addr, None).expect("spawn");
        let deadline = Instant::now() + Duration::from_secs(3);
        let res = loop {
            if let Some(r) = job.try_take() {
                break r;
            }
            assert!(
                Instant::now() < deadline,
                "background fetch never completed"
            );
            thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(res.unwrap(), fake_resp);
        srv.join().unwrap();

        // 2. Phone accepts but never answers: spawning and dropping must not block.
        let silent = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let silent_addr = silent.local_addr().unwrap();
        let started = Instant::now();
        let job =
            PhoneFetchJob::spawn_addr(handoff_ptr(silent_addr, session_id), silent_addr, None)
                .expect("spawn");
        assert!(job.try_take().is_none());
        drop(job);
        assert!(started.elapsed() < Duration::from_millis(100));
        drop(silent);

        // 3. Non-private-LAN targets are refused up front.
        let public = LanHandoffPointer {
            ip: Ipv4Addr::new(8, 8, 8, 8),
            port: 18334,
            session_id,
        };
        assert!(PhoneFetchJob::spawn(public, None).is_err());
    }
}
