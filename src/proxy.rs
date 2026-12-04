//! `zwinger proxy` (REQ-ZW-054, zwinger#14): an HTTP CONNECT proxy that lets a session reach
//! exact host names only, on port 443.
//!
//! The session reaches it on a loopback port (macOS `allow_loopback_ports`; on Linux, the
//! namespace design of #14). It refuses:
//! - any method other than CONNECT, so no plain-HTTP request leaves unencrypted;
//! - an IP literal, so a name check cannot be skipped;
//! - a host not named exactly in the allow list, and any port other than 443;
//! - a name that resolves to any address that is not public (loopback, private, link-local,
//!   carrier-grade NAT, unique-local and the like), so an allowed name cannot be pointed at
//!   an internal service (DNS rebinding);
//! - a tunnel whose TLS ClientHello names a different server, or none, so an allowed name
//!   cannot front for another site on the same address; nothing leaves before that check.
//!
//! Every decision is one JSON line in the audit log. The proxy runs outside the session; its
//! allow list is what the session may reach, so it is given on the command line or by the
//! supervisor, never by the session.

use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{RecvTimeoutError, SyncSender, TrySendError};
use std::time::{Duration, Instant};

/// The one port a tunnel may go to.
pub const PORT: u16 = 443;
/// The most header bytes read before the request is refused.
const MAX_HEADER: usize = 8 * 1024;
/// The most hosts an allow list may name (wit/zwinger-core.wit, `configure`).
pub const MAX_ALLOW_HOSTS: usize = 64;
/// The most bytes the names in an allow list may add up to (wit/zwinger-core.wit, `configure`):
/// the decision core receives them in its fixed arena.
pub const MAX_ALLOW_BYTES: usize = 8 * 1024;

/// Exact host names, lower-case, without a trailing dot.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policy {
    allow: Vec<String>,
}

impl Policy {
    /// The allow list, each name checked as the profile checks `network.allow`.
    pub fn new(hosts: &[String]) -> Result<Policy, String> {
        let bytes: usize = hosts.iter().map(String::len).sum();
        if hosts.len() > MAX_ALLOW_HOSTS || bytes > MAX_ALLOW_BYTES {
            return Err(format!(
                "proxy: the allow list names {} hosts in {bytes} bytes; at most {MAX_ALLOW_HOSTS} \
                 hosts in {MAX_ALLOW_BYTES} bytes",
                hosts.len()
            ));
        }
        let mut allow = Vec::new();
        for h in hosts {
            if !host_ok(h) {
                return Err(format!("proxy: {h:?} is not an exact host name"));
            }
            allow.push(normal(h));
        }
        Ok(Policy { allow })
    }
}

/// An exact host name: no wildcard, path, port, whitespace or IP literal.
pub fn host_ok(h: &str) -> bool {
    !h.is_empty()
        && !h.contains(['*', '/', ':', '[', ']'])
        && !h.contains(char::is_whitespace)
        && h.parse::<IpAddr>().is_err()
}

fn normal(h: &str) -> String {
    h.trim_end_matches('.').to_ascii_lowercase()
}

/// The host and port of a request line `CONNECT host:port HTTP/1.1`.
pub fn parse_connect(line: &str) -> Result<(String, u16), &'static str> {
    let mut parts = line.split_ascii_whitespace();
    let (Some(method), Some(authority), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("malformed request line");
    };
    if !version.starts_with("HTTP/1.") {
        return Err("not HTTP/1.x");
    }
    if method != "CONNECT" {
        return Err("only CONNECT is allowed");
    }
    if authority.starts_with('[') {
        return Err("IP literal");
    }
    let (host, port) = authority.rsplit_once(':').ok_or("no port")?;
    let port: u16 = port.parse().map_err(|_| "bad port")?;
    Ok((normal(host), port))
}

/// Whether the policy allows a tunnel to `host:port`, before any name is resolved.
pub fn decide(policy: &Policy, host: &str, port: u16) -> Result<(), &'static str> {
    if host.parse::<IpAddr>().is_ok() {
        return Err("IP literal");
    }
    if port != PORT {
        return Err("port other than 443");
    }
    if !policy.allow.iter().any(|a| a == host) {
        return Err("host not allowed");
    }
    Ok(())
}

/// A globally routable address. Everything a name could be pointed at inside a network is
/// not: loopback, private, link-local, carrier-grade NAT, unique-local, documentation,
/// benchmarking, multicast, broadcast and unspecified ranges.
pub fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => public_v4(v4),
        IpAddr::V6(v6) => public_v6(v6),
    }
}

fn public_v4(a: Ipv4Addr) -> bool {
    let o = a.octets();
    !(a.is_loopback()
        || a.is_private()
        || a.is_link_local()
        || a.is_broadcast()
        || a.is_unspecified()
        || a.is_multicast()
        || a.is_documentation()
        || o[0] == 0
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 192 && o[1] == 88 && o[2] == 99)
        || (o[0] == 198 && (o[1] & 0xfe) == 18)
        || o[0] >= 240)
}

/// Deny by default: only global unicast (2000::/3) is public, minus the blocks that carry or
/// stand in for another address. Everything outside 2000::/3 is refused, which covers
/// loopback, unique-local, link-local, site-local (fec0::/10), multicast, discard (100::/64),
/// NAT64 (64:ff9b::/96, 64:ff9b:1::/48) and IPv4-compatible (::/96) addresses. An IPv4-mapped
/// address is judged as the IPv4 address it carries.
fn public_v6(a: Ipv6Addr) -> bool {
    if let Some(v4) = a.to_ipv4_mapped() {
        return public_v4(v4);
    }
    let s = a.segments();
    (s[0] & 0xe000) == 0x2000
        // 2001::/23, IETF protocol assignments, Teredo (2001::/32) among them.
        && !(s[0] == 0x2001 && s[1] < 0x0200)
        // 2001:db8::/32, documentation.
        && !(s[0] == 0x2001 && s[1] == 0x0db8)
        // 2002::/16, 6to4: the IPv4 address it embeds is reached through a relay.
        && s[0] != 0x2002
        // 3fff::/20, documentation.
        && (s[0] & 0xfff0) != 0x3ff0
}

/// Resolve `host:port`, refusing when any address it resolves to is not public: a name with
/// one internal address among public ones is refused too.
pub fn resolve_public(host: &str, port: u16) -> Result<SocketAddr, &'static str> {
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|_| "does not resolve")?
        .collect();
    if addrs.is_empty() {
        return Err("does not resolve");
    }
    if addrs.iter().any(|a| !public(a.ip())) {
        return Err("resolves to a non-public address");
    }
    Ok(addrs[0])
}

/// One audit line: what was asked and what was decided.
pub fn audit_line(host: &str, port: u16, verdict: Result<(), &str>) -> String {
    let time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let v = match verdict {
        Ok(()) => serde_json::json!({
            "schema": "zwinger.proxy.v1", "time": time, "host": host, "port": port,
            "verdict": "allowed",
        }),
        Err(why) => serde_json::json!({
            "schema": "zwinger.proxy.v1", "time": time, "host": host, "port": port,
            "verdict": "refused", "reason": why,
        }),
    };
    v.to_string()
}

/// What one client may cost the proxy (REQ-ZW-056). Every bound fails closed: a client that
/// reaches one is refused or disconnected, never relayed without the checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Connections served at once. One more is answered 503 and closed.
    pub clients: usize,
    /// From accept to a decision, over the request and the TLS ClientHello together, so a
    /// client cannot hold a connection by sending one byte at a time.
    pub decide: Duration,
    /// An open tunnel with no bytes in either direction for this long is closed.
    pub idle: Duration,
    /// The longest wait for a name to resolve.
    pub resolve: Duration,
    /// Resolutions running at once, counting those past their deadline, which the system
    /// resolver cannot cancel. Beyond this, names are refused until one finishes.
    pub resolutions: usize,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            clients: 64,
            decide: Duration::from_secs(10),
            idle: Duration::from_secs(300),
            resolve: Duration::from_secs(5),
            resolutions: 16,
        }
    }
}

/// Where decisions are recorded. `keep` marks a record that must not be lost: an allowed
/// tunnel opens only when `record` returned true for it.
pub trait Audit {
    fn record(&mut self, line: String, keep: bool) -> bool;
}

/// Tests read the lines back.
impl Audit for Vec<u8> {
    fn record(&mut self, line: String, _keep: bool) -> bool {
        self.extend(line.as_bytes());
        self.push(b'\n');
        true
    }
}

/// A socket read that fails once `until` has passed, whatever the per-read pace.
struct Timed {
    s: TcpStream,
    until: Instant,
    expired: bool,
}

impl Read for Timed {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            self.expired = true;
            return Err(ErrorKind::TimedOut.into());
        }
        self.s.set_read_timeout(Some(left))?;
        let r = self.s.read(buf);
        if let Err(e) = &r
            && matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
        {
            self.expired = true;
        }
        r
    }
}

/// Serve one client connection: read the request, decide, and either refuse it or relay bytes
/// both ways until either side closes or the tunnel goes idle. `resolve` and `log` are
/// parameters so tests can point an allowed name at a local server and read the audit lines.
pub fn serve(
    client: TcpStream,
    policy: &Policy,
    limits: &Limits,
    resolve: &dyn Fn(&str, u16) -> Result<SocketAddr, &'static str>,
    log: &mut dyn Audit,
) {
    let Ok(reader_side) = client.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(Timed {
        s: reader_side,
        until: Instant::now() + limits.decide,
        expired: false,
    });
    let mut client = client;
    let (host, port, verdict) = match read_request(&mut reader) {
        Ok((host, port)) => {
            let v = decide(policy, &host, port).and_then(|()| resolve(&host, port));
            (host, port, v.map_err(|why| (why, "403 Forbidden")))
        }
        Err(_) if reader.get_ref().expired => (
            String::new(),
            0,
            Err((
                "client did not finish the request in time",
                "408 Request Timeout",
            )),
        ),
        Err(why) => {
            let status = match why {
                "only CONNECT is allowed" => "405 Method Not Allowed",
                "IP literal" => "403 Forbidden",
                _ => "400 Bad Request",
            };
            (String::new(), 0, Err((why, status)))
        }
    };
    let mut audit =
        |verdict: Result<(), &str>, keep| log.record(audit_line(&host, port, verdict), keep);
    let addr = match verdict {
        Ok(a) => a,
        Err((why, status)) => {
            audit(Err(why), false);
            let _ = write!(
                client,
                "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            return;
        }
    };
    if write!(client, "HTTP/1.1 200 Connection established\r\n\r\n").is_err() {
        return;
    }
    // Nothing leaves before the TLS ClientHello names the same host as the CONNECT line, so
    // an allowed name cannot front for another site on the same address.
    let hello = match read_client_hello(&mut reader, &host) {
        Ok(record) => record,
        Err(_) if reader.get_ref().expired => {
            audit(
                Err("client did not send its TLS ClientHello in time"),
                false,
            );
            return;
        }
        Err(why) => {
            audit(Err(why), false);
            return;
        }
    };
    // Connect to the address that was checked, not to a second resolution of the name.
    let Ok(mut upstream) = TcpStream::connect_timeout(&addr, Duration::from_secs(10)) else {
        audit(Err("upstream did not accept the connection"), false);
        return;
    };
    // No tunnel without its record: when the audit log cannot take it, the tunnel closes.
    if !audit(Ok(()), true) {
        return;
    }
    // The ClientHello, then any bytes the client sent after it that are already buffered.
    let early = reader.buffer().to_vec();
    if upstream.write_all(&hello).is_err()
        || (!early.is_empty() && upstream.write_all(&early).is_err())
    {
        return;
    }
    relay(client, upstream, limits.idle);
}

/// Copy bytes both ways until both sides have closed, or until neither side has sent anything
/// for `idle`, then close both.
fn relay(client: TcpStream, upstream: TcpStream, idle: Duration) {
    let start = Instant::now();
    let last = Arc::new(AtomicU64::new(0));
    let tick = (idle / 4).clamp(Duration::from_millis(10), Duration::from_secs(1));
    let pump = move |mut from: TcpStream, mut to: TcpStream, last: Arc<AtomicU64>| {
        let mut buf = vec![0u8; MAX_RECORD];
        let _ = from.set_read_timeout(Some(tick));
        let _ = to.set_write_timeout(Some(tick));
        loop {
            match from.read(&mut buf) {
                Ok(0) => {
                    let _ = to.shutdown(Shutdown::Write);
                    return;
                }
                Ok(n) => {
                    if !write_within(&mut to, &buf[..n], idle) {
                        break;
                    }
                    let now = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                    last.store(now, Ordering::Relaxed);
                }
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    let quiet = start
                        .elapsed()
                        .saturating_sub(Duration::from_millis(last.load(Ordering::Relaxed)));
                    if quiet >= idle {
                        break;
                    }
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        let _ = from.shutdown(Shutdown::Both);
        let _ = to.shutdown(Shutdown::Both);
    };
    let (Ok(up_read), Ok(client_write)) = (upstream.try_clone(), client.try_clone()) else {
        return;
    };
    let down_last = last.clone();
    let Ok(down) = std::thread::Builder::new()
        .stack_size(STACK)
        .spawn(move || pump(up_read, client_write, down_last))
    else {
        return;
    };
    pump(client, upstream, last);
    let _ = down.join();
}

/// Write all of `data`, giving up when the peer has taken no byte for `idle`: a client that
/// stops reading would otherwise hold the tunnel in a blocked write forever.
fn write_within(to: &mut TcpStream, mut data: &[u8], idle: Duration) -> bool {
    let mut progress = Instant::now();
    while !data.is_empty() {
        match to.write(data) {
            Ok(0) => return false,
            Ok(n) => {
                data = &data[n..];
                progress = Instant::now();
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if progress.elapsed() >= idle {
                    return false;
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }
    true
}

/// Stack for each connection's threads: their buffers are on the heap.
const STACK: usize = 256 * 1024;

/// The largest TLS record body (RFC 8446 5.1: 2^14 bytes of plaintext).
const MAX_RECORD: usize = 16 * 1024;

/// Read the client's first TLS record and return it whole, if it is a ClientHello whose
/// server name equals `host`. Refuses a first record that is not a handshake, a ClientHello
/// split over several records, a missing server name, a different one, and an encrypted one
/// (ECH or ESNI), whose outer name the client chooses freely.
fn read_client_hello(reader: &mut impl Read, host: &str) -> Result<Vec<u8>, &'static str> {
    let mut record = vec![0u8; 5];
    reader
        .read_exact(&mut record)
        .map_err(|_| "no TLS ClientHello")?;
    let len = usize::from(u16::from_be_bytes([record[3], record[4]]));
    if record[0] != 0x16 || len > MAX_RECORD {
        return Err("first bytes are not a TLS handshake");
    }
    record.resize(5 + len, 0);
    reader
        .read_exact(&mut record[5..])
        .map_err(|_| "no TLS ClientHello")?;
    match server_name(&record[5..])? {
        Some(name) if normal(&name) == host => Ok(record),
        Some(_) => Err("TLS server name differs from the CONNECT host"),
        None => Err("TLS ClientHello names no server"),
    }
}

/// The server name in a ClientHello handshake message (RFC 8446 4.1.2, RFC 6066 3).
pub fn server_name(msg: &[u8]) -> Result<Option<String>, &'static str> {
    const BAD: &str = "malformed TLS ClientHello";
    let mut c = Cursor { b: msg };
    if c.u8()? != 1 {
        return Err("first handshake message is not a ClientHello");
    }
    let len = c.u24()?;
    let body = c
        .bytes(len)
        .map_err(|_| "TLS ClientHello split over records")?;
    let mut c = Cursor { b: body };
    c.bytes(2 + 32)?; // legacy_version, random
    let n = usize::from(c.u8()?);
    c.bytes(n)?; // legacy_session_id
    let n = c.u16()?;
    c.bytes(n)?; // cipher_suites
    let n = usize::from(c.u8()?);
    c.bytes(n)?; // legacy_compression_methods
    if c.b.is_empty() {
        return Ok(None);
    }
    let n = c.u16()?;
    let mut ext = Cursor { b: c.bytes(n)? };
    let mut found = None;
    while !ext.b.is_empty() {
        let kind = ext.u16()?;
        let n = ext.u16()?;
        let data = ext.bytes(n)?;
        // encrypted_client_hello (0xfe0d, and 0xfe08 to 0xfe0c in its drafts, refused as the
        // whole 0xfe00 block) and the draft ESNI (0xffce): the client picks the outer name
        // freely, so it could name the allowed host and hide the real one inside.
        if (0xfe00..=0xfe0f).contains(&kind) || kind == 0xffce {
            return Err("TLS ClientHello carries an encrypted server name");
        }
        if kind != 0 {
            continue;
        }
        if found.is_some() {
            return Err(BAD);
        }
        let mut list = Cursor { b: data };
        let n = list.u16()?;
        let mut names = Cursor { b: list.bytes(n)? };
        while !names.b.is_empty() {
            let name_type = names.u8()?;
            let n = names.u16()?;
            let name = names.bytes(n)?;
            if name_type == 0 {
                if found.is_some() {
                    return Err(BAD);
                }
                found = Some(String::from_utf8(name.to_vec()).map_err(|_| BAD)?);
            }
        }
    }
    Ok(found)
}

/// A reader over a byte slice that refuses to run past its end.
struct Cursor<'a> {
    b: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn bytes(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        if n > self.b.len() {
            return Err("malformed TLS ClientHello");
        }
        let (head, rest) = self.b.split_at(n);
        self.b = rest;
        Ok(head)
    }
    fn u8(&mut self) -> Result<u8, &'static str> {
        Ok(self.bytes(1)?[0])
    }
    fn u16(&mut self) -> Result<usize, &'static str> {
        let b = self.bytes(2)?;
        Ok(usize::from(u16::from_be_bytes([b[0], b[1]])))
    }
    fn u24(&mut self) -> Result<usize, &'static str> {
        let b = self.bytes(3)?;
        Ok(usize::from(b[0]) << 16 | usize::from(b[1]) << 8 | usize::from(b[2]))
    }
}

/// The audit log shared by every connection. Connections hand lines to one writer thread
/// through a bounded queue, so a slow or stalled sink never stalls a refusal, and a session
/// that floods refusals cannot fill the disk at its own pace:
/// - a line marked `keep` (an allowed tunnel) counts only once the writer has written and
///   flushed it and said so within `ack`; when the queue is full, the write fails or the
///   writer does not answer in time, `record` returns false and the tunnel does not open;
/// - other lines (refusals) are dropped when the queue is full, and at most `refusals` of
///   them are written per `window`. Both are counted, and the count is written once per
///   window as a `"verdict":"unlogged"` line.
#[derive(Clone)]
pub struct AuditLog {
    tx: SyncSender<(String, Option<SyncSender<bool>>)>,
    dropped: Arc<AtomicU64>,
    ack: Duration,
}

impl AuditLog {
    /// Up to 1024 queued lines, 50 refusal lines per second, 2 s to confirm a kept line.
    pub fn start(sink: Box<dyn Write + Send>) -> AuditLog {
        AuditLog::with(
            sink,
            1024,
            50,
            Duration::from_secs(1),
            Duration::from_secs(2),
        )
    }

    fn with(
        mut sink: Box<dyn Write + Send>,
        queue: usize,
        refusals: usize,
        window: Duration,
        ack: Duration,
    ) -> AuditLog {
        let (tx, rx) = std::sync::mpsc::sync_channel::<(String, Option<SyncSender<bool>>)>(queue);
        let dropped = Arc::new(AtomicU64::new(0));
        let counted = dropped.clone();
        std::thread::spawn(move || {
            let (mut opened, mut written, mut unlogged) = (Instant::now(), 0, 0);
            loop {
                let next = rx.recv_timeout(window);
                let gone = matches!(next, Err(RecvTimeoutError::Disconnected));
                if opened.elapsed() >= window || gone {
                    let n = unlogged + counted.swap(0, Ordering::Relaxed);
                    if n > 0 {
                        let _ = writeln!(sink, "{}", unlogged_line(n));
                        let _ = sink.flush();
                    }
                    (opened, written, unlogged) = (Instant::now(), 0, 0);
                }
                match next {
                    // `finish`: write the refusals counted so far, then confirm.
                    Ok((line, Some(done))) if line.is_empty() => {
                        let n = unlogged + counted.swap(0, Ordering::Relaxed);
                        if n > 0 {
                            let _ = writeln!(sink, "{}", unlogged_line(n));
                        }
                        unlogged = 0;
                        let _ = done.try_send(sink.flush().is_ok());
                    }
                    Ok((line, Some(done))) => {
                        let ok = writeln!(sink, "{line}").is_ok() && sink.flush().is_ok();
                        let _ = done.try_send(ok);
                    }
                    Ok((line, None)) if written < refusals => {
                        written += 1;
                        let _ = writeln!(sink, "{line}");
                        let _ = sink.flush();
                    }
                    Ok(_) => unlogged += 1,
                    Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => return,
                }
            }
        });
        AuditLog { tx, dropped, ack }
    }

    /// Write the refusals counted but not yet written, and wait up to `wait` for the writer to
    /// flush everything queued before. For the end of a session: the process exits next.
    pub fn finish(&self, wait: Duration) -> bool {
        let (done, flushed) = std::sync::mpsc::sync_channel(1);
        send_within(&self.tx, (String::new(), Some(done)), wait)
            && flushed.recv_timeout(wait) == Ok(true)
    }
}

/// `SyncSender::send` with a deadline: retry `try_send` while the queue is full.
fn send_within<T>(tx: &SyncSender<T>, mut t: T, wait: Duration) -> bool {
    let until = Instant::now() + wait;
    loop {
        match tx.try_send(t) {
            Ok(()) => return true,
            Err(TrySendError::Disconnected(_)) => return false,
            Err(TrySendError::Full(back)) if Instant::now() < until => {
                t = back;
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(TrySendError::Full(_)) => return false,
        }
    }
}

impl Audit for AuditLog {
    fn record(&mut self, line: String, keep: bool) -> bool {
        if !keep {
            if let Err(TrySendError::Full(_)) = self.tx.try_send((line, None)) {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
            return true;
        }
        let (done, written) = std::sync::mpsc::sync_channel(1);
        self.tx.try_send((line, Some(done))).is_ok() && written.recv_timeout(self.ack) == Ok(true)
    }
}

/// How many refusals in the last window were counted but not written one by one.
fn unlogged_line(n: u64) -> String {
    let time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    serde_json::json!({
        "schema": "zwinger.proxy.v1", "time": time, "verdict": "unlogged", "refusals": n,
    })
    .to_string()
}

/// Listen on `addr`, which must be a loopback address, and serve connections with real DNS
/// through `resolve_public`, within the default `Limits`. Returns only on a bind failure.
pub fn listen(addr: SocketAddr, policy: Policy, log: AuditLog) -> Result<(), String> {
    if !addr.ip().is_loopback() {
        return Err(format!(
            "proxy: {addr} is not a loopback address; the proxy listens only where the host's own sessions reach it"
        ));
    }
    let listener = TcpListener::bind(addr).map_err(|e| format!("proxy: bind {addr}: {e}"))?;
    serve_on(listener, policy, log);
    Err("proxy: the listener stopped".into())
}

/// Serve connections on `listener`, already bound, with real DNS through `resolve_public`,
/// within the default `Limits`. `zwinger run` passes the socket a session bound inside its
/// network namespace (`linux::confine`). Returns only if accepting stops for good.
pub fn serve_on(listener: TcpListener, policy: Policy, log: AuditLog) {
    let limits = Limits::default();
    let running = Arc::new(AtomicUsize::new(0));
    let resolve =
        move |host: &str, port: u16| resolve_within(resolve_public, host, port, &limits, &running);
    accept_loop(listener, policy, limits, Arc::new(resolve), log);
}

type Resolve = dyn Fn(&str, u16) -> Result<SocketAddr, &'static str> + Send + Sync;

/// Serve each connection on its own thread, at most `limits.clients` at once. A connection
/// beyond that is answered 503 and closed, and recorded as "proxy at capacity".
fn accept_loop(
    listener: TcpListener,
    policy: Policy,
    limits: Limits,
    resolve: Arc<Resolve>,
    log: AuditLog,
) {
    /// One served connection; dropping it frees the slot, however the thread ends.
    struct Slot(Arc<AtomicUsize>);
    impl Drop for Slot {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::Relaxed);
        }
    }
    let policy = Arc::new(policy);
    let active = Arc::new(AtomicUsize::new(0));
    for conn in listener.incoming() {
        let mut client = match conn {
            Ok(c) => c,
            // Out of descriptors (EMFILE) or similar: the error repeats until a connection
            // closes, so wait instead of spinning.
            Err(_) => {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        if active.load(Ordering::Relaxed) >= limits.clients {
            let _ = client.set_nonblocking(true);
            let _ = client.write_all(
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            log.clone()
                .record(audit_line("", 0, Err("proxy at capacity")), false);
            continue;
        }
        active.fetch_add(1, Ordering::Relaxed);
        let slot = Slot(active.clone());
        let (policy, resolve, mut log) = (policy.clone(), resolve.clone(), log.clone());
        // If the thread cannot start, the closure is dropped with the slot and the client.
        let _ = std::thread::Builder::new()
            .stack_size(STACK)
            .spawn(move || {
                let _slot = slot;
                serve(client, &policy, &limits, &*resolve, &mut log);
            });
    }
}

/// `resolve(host, port)`, waiting at most `limits.resolve`. The system resolver cannot be
/// cancelled, so a resolution past its deadline keeps running on its own thread. `running`
/// counts resolutions in progress; while `limits.resolutions` run, every name is refused.
fn resolve_within(
    resolve: fn(&str, u16) -> Result<SocketAddr, &'static str>,
    host: &str,
    port: u16,
    limits: &Limits,
    running: &Arc<AtomicUsize>,
) -> Result<SocketAddr, &'static str> {
    // Take a slot only while one is free, in one step, so concurrent lookups cannot pass the cap.
    let mut n = running.load(Ordering::Relaxed);
    loop {
        if n >= limits.resolutions {
            return Err("too many names still resolving");
        }
        match running.compare_exchange_weak(n, n + 1, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(now) => n = now,
        }
    }
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let (host, count) = (host.to_string(), running.clone());
    let spawned = std::thread::Builder::new()
        .stack_size(STACK)
        .spawn(move || {
            let _ = tx.send(resolve(&host, port));
            count.fetch_sub(1, Ordering::Relaxed);
        });
    if spawned.is_err() {
        running.fetch_sub(1, Ordering::Relaxed);
        return Err("does not resolve");
    }
    rx.recv_timeout(limits.resolve)
        .unwrap_or(Err("name did not resolve in time"))
}

/// Read the request line and the headers up to the blank line, at most `MAX_HEADER` bytes.
fn read_request(reader: &mut impl BufRead) -> Result<(String, u16), &'static str> {
    let mut total = 0;
    let mut first = String::new();
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader
            .by_ref()
            .take((MAX_HEADER - total) as u64 + 1)
            .read_line(&mut line)
            .map_err(|_| "malformed request line")?;
        total += n;
        if n == 0 || total > MAX_HEADER {
            return Err(if total > MAX_HEADER {
                "header too long"
            } else {
                "malformed request line"
            });
        }
        if first.is_empty() {
            first = line.trim_end().to_string();
        } else if line == "\r\n" || line == "\n" {
            break;
        }
    }
    parse_connect(&first)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> Policy {
        Policy::new(&["api.github.com".into(), "Example.org.".into()]).unwrap()
    }

    // rivet: verifies REQ-ZW-054
    #[test]
    fn only_exact_names_on_443_pass_the_policy() {
        let p = policy();
        assert_eq!(decide(&p, "api.github.com", 443), Ok(()));
        assert_eq!(decide(&p, "example.org", 443), Ok(()), "normalised");
        assert_eq!(decide(&p, "github.com", 443), Err("host not allowed"));
        assert_eq!(decide(&p, "x.api.github.com", 443), Err("host not allowed"));
        assert_eq!(decide(&p, "api.github.com", 22), Err("port other than 443"));
        assert_eq!(decide(&p, "140.82.112.5", 443), Err("IP literal"));
        for bad in ["*.github.com", "a:1", "a b", "", "10.0.0.1", "[::1]", "a/b"] {
            assert!(Policy::new(&[bad.into()]).is_err(), "{bad}");
        }
        // The bounds the decide interface states for configure: at the limit, and one past it.
        let hosts = |n: usize, len: usize| -> Vec<String> {
            (0..n).map(|i| format!("{i:0>len$}.example")).collect()
        };
        assert!(Policy::new(&hosts(MAX_ALLOW_HOSTS, 3)).is_ok());
        assert!(Policy::new(&hosts(MAX_ALLOW_HOSTS + 1, 3)).is_err());
        let fit = MAX_ALLOW_BYTES / 32 - ".example".len();
        assert_eq!(
            hosts(32, fit).iter().map(String::len).sum::<usize>(),
            MAX_ALLOW_BYTES
        );
        assert!(Policy::new(&hosts(32, fit)).is_ok());
        let e = Policy::new(&hosts(32, fit + 1)).unwrap_err();
        assert!(e.contains("bytes; at most"), "{e}");
    }

    #[test]
    fn the_request_line_is_parsed_strictly() {
        assert_eq!(
            parse_connect("CONNECT API.github.com.:443 HTTP/1.1"),
            Ok(("api.github.com".into(), 443))
        );
        assert_eq!(
            parse_connect("GET http://a/ HTTP/1.1"),
            Err("only CONNECT is allowed")
        );
        assert_eq!(
            parse_connect("CONNECT [::1]:443 HTTP/1.1"),
            Err("IP literal")
        );
        assert_eq!(parse_connect("CONNECT a HTTP/1.1"), Err("no port"));
        assert_eq!(parse_connect("CONNECT a:x HTTP/1.1"), Err("bad port"));
        assert_eq!(
            parse_connect("CONNECT a:443 HTTP/1.1 x"),
            Err("malformed request line")
        );
        assert_eq!(parse_connect("CONNECT a:443 SPDY/3"), Err("not HTTP/1.x"));
    }

    // rivet: verifies REQ-ZW-054
    #[test]
    fn internal_addresses_are_not_public() {
        for a in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "240.0.0.1",
            "::1",
            "::",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "ff02::1",
            "2001:db8::1",
            "::ffff:10.0.0.1",
            "192.88.99.1",
            // addresses that carry another address: NAT64, IPv4-compatible, 6to4, Teredo
            "64:ff9b::a00:1",
            "64:ff9b:1::a00:1",
            "::10.0.0.1",
            "2002:a00:1::1",
            "2001:0:4136:e378::1",
            // site-local, discard, benchmarking, ORCHID, the new documentation block
            "fec0::1",
            "100::1",
            "2001:2::1",
            "2001:10::1",
            "3fff::1",
            // outside 2000::/3 and not yet assigned
            "4000::1",
            "1::1",
        ] {
            assert!(!public(a.parse().unwrap()), "{a}");
        }
        for a in [
            "140.82.112.5",
            "1.1.1.1",
            "2606:4700::1111",
            "::ffff:1.1.1.1",
            "2a00:1450::1",
            "2001:4860:4860::8888",
        ] {
            assert!(public(a.parse().unwrap()), "{a}");
        }
    }

    /// Run `serve` for one connection on a local listener, with `resolve` standing in for DNS.
    fn proxy_once(
        resolve: impl Fn(&str, u16) -> Result<SocketAddr, &'static str> + Send + 'static,
    ) -> (SocketAddr, std::thread::JoinHandle<String>) {
        proxy_once_with(Limits::default(), resolve)
    }

    fn proxy_once_with(
        limits: Limits,
        resolve: impl Fn(&str, u16) -> Result<SocketAddr, &'static str> + Send + 'static,
    ) -> (SocketAddr, std::thread::JoinHandle<String>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let h = std::thread::spawn(move || {
            let (c, _) = l.accept().unwrap();
            let mut log = Vec::new();
            serve(c, &policy(), &limits, &resolve, &mut log);
            String::from_utf8(log).unwrap()
        });
        (addr, h)
    }

    fn reply(addr: SocketAddr, request: &str) -> (String, TcpStream) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(request.as_bytes()).unwrap();
        // One byte at a time: a buffered reader would also take the bytes after the status
        // line, which the tunnel test reads from the stream itself.
        let mut status = Vec::new();
        let mut b = [0u8; 1];
        while !status.ends_with(b"\n") && s.read(&mut b).unwrap() == 1 {
            status.push(b[0]);
        }
        (String::from_utf8(status).unwrap(), s)
    }

    /// A TLS record holding a ClientHello, with `name` as its server_name extension.
    fn client_hello(name: Option<&str>) -> Vec<u8> {
        client_hello_with(name, &[])
    }

    /// The same, with `extra` appended to the extensions.
    fn client_hello_with(name: Option<&str>, extra: &[u8]) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend([7u8; 32]); // random
        body.push(0); // session id
        body.extend([0, 2, 0x13, 1]); // one cipher suite
        body.extend([1, 0]); // null compression
        let mut ext = Vec::new();
        // An extension before the name, which the parser must skip.
        ext.extend([0, 43, 0, 3, 2, 3, 4]);
        if let Some(n) = name {
            let n = n.as_bytes();
            let entry_len = 3 + n.len();
            ext.extend([0, 0]);
            ext.extend(u16::try_from(2 + entry_len).unwrap().to_be_bytes());
            ext.extend(u16::try_from(entry_len).unwrap().to_be_bytes());
            ext.push(0);
            ext.extend(u16::try_from(n.len()).unwrap().to_be_bytes());
            ext.extend(n);
        }
        ext.extend(extra);
        body.extend(u16::try_from(ext.len()).unwrap().to_be_bytes());
        body.extend(ext);
        let mut msg = vec![1];
        msg.extend(&u32::try_from(body.len()).unwrap().to_be_bytes()[1..]);
        msg.extend(body);
        let mut record = vec![0x16, 3, 1];
        record.extend(u16::try_from(msg.len()).unwrap().to_be_bytes());
        record.extend(msg);
        record
    }

    // rivet: verifies REQ-ZW-054
    #[test]
    fn the_server_name_is_read_from_a_client_hello() {
        let r = client_hello(Some("api.github.com"));
        assert_eq!(server_name(&r[5..]), Ok(Some("api.github.com".into())));
        assert_eq!(server_name(&client_hello(None)[5..]), Ok(None));
        // Every truncation is refused, never read past the end.
        for cut in 5..r.len() {
            assert!(server_name(&r[5..cut]).is_err(), "cut at {cut}");
        }
        let mut not_hello = r[5..].to_vec();
        not_hello[0] = 2;
        assert!(server_name(&not_hello).is_err());
    }

    /// CONNECT to the allowed name through the proxy, then send `first` as the first bytes of
    /// the tunnel. Returns what came back through the tunnel and the audit log.
    fn tunnel(first: &[u8]) -> (Vec<u8>, String) {
        // An echo server stands in for the allowed host's public address: it sends back the
        // five bytes after the ClientHello.
        let echo = TcpListener::bind("127.0.0.1:0").unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let hello_len = first.len();
        std::thread::spawn(move || {
            if let Ok((mut c, _)) = echo.accept() {
                let mut b = vec![0u8; hello_len + 5];
                if c.read_exact(&mut b).is_ok() {
                    let _ = c.write_all(&b[hello_len..]);
                }
            }
        });
        let (addr, h) = proxy_once(move |_, _| Ok(echo_addr));
        let (status, mut s) = reply(
            addr,
            "CONNECT api.github.com:443 HTTP/1.1\r\nHost: x\r\n\r\n",
        );
        assert_eq!(status, "HTTP/1.1 200 Connection established\r\n");
        // The blank line after the status, then the tunnel.
        let mut blank = [0u8; 2];
        s.read_exact(&mut blank).unwrap();
        let mut sent = first.to_vec();
        sent.extend(b"hello");
        let _ = s.write_all(&sent);
        let _ = s.shutdown(std::net::Shutdown::Write);
        let mut back = Vec::new();
        let _ = s.read_to_end(&mut back);
        (back, h.join().unwrap())
    }

    // rivet: verifies REQ-ZW-054
    #[test]
    fn an_allowed_tunnel_relays_both_ways_and_is_logged() {
        let (back, log) = tunnel(&client_hello(Some("API.github.com.")));
        assert_eq!(back, b"hello");
        assert!(log.contains("\"verdict\":\"allowed\"") && log.contains("api.github.com"));
    }

    // rivet: verifies REQ-ZW-054
    #[test]
    fn a_tunnel_whose_tls_names_another_host_is_closed_before_anything_leaves() {
        for (first, reason) in [
            (
                client_hello(Some("evil.example")),
                "TLS server name differs from the CONNECT host",
            ),
            (client_hello(None), "TLS ClientHello names no server"),
            // The allowed name outside, anything inside: ECH, then the draft ESNI.
            (
                client_hello_with(Some("api.github.com"), &[0xfe, 0x0d, 0, 1, 0]),
                "encrypted server name",
            ),
            (
                client_hello_with(Some("api.github.com"), &[0xff, 0xce, 0, 1, 0]),
                "encrypted server name",
            ),
            (
                client_hello_with(Some("api.github.com"), &[0xfe, 0x08, 0, 1, 0]),
                "encrypted server name",
            ),
            (
                b"GET / HTTP/1.1\r\n\r\n".to_vec(),
                "first bytes are not a TLS handshake",
            ),
        ] {
            let (back, log) = tunnel(&first);
            assert!(back.is_empty(), "{reason}: {back:?}");
            assert!(log.contains(reason), "{log}");
            assert!(!log.contains("\"verdict\":\"allowed\""), "{log}");
        }
    }

    // rivet: verifies REQ-ZW-054
    #[test]
    fn refusals_answer_without_connecting_and_are_logged() {
        let refused = |req: &str, status: &str, reason: &str| {
            // A resolver that must not be reached for a policy refusal.
            let (addr, h) = proxy_once(|_, _| Err("does not resolve"));
            let (got, _s) = reply(addr, req);
            assert!(
                got.starts_with(&format!("HTTP/1.1 {status}")),
                "{req}: {got}"
            );
            let log = h.join().unwrap();
            assert!(log.contains(reason), "{req}: {log}");
        };
        refused(
            "CONNECT github.com:443 HTTP/1.1\r\n\r\n",
            "403",
            "host not allowed",
        );
        refused("CONNECT 1.1.1.1:443 HTTP/1.1\r\n\r\n", "403", "IP literal");
        refused(
            "CONNECT api.github.com:80 HTTP/1.1\r\n\r\n",
            "403",
            "port other than 443",
        );
        refused(
            "GET http://api.github.com/ HTTP/1.1\r\n\r\n",
            "405",
            "only CONNECT",
        );
        refused("CONNECT [::1]:443 HTTP/1.1\r\n\r\n", "403", "IP literal");
        refused("CONNECT api.github.com HTTP/1.1\r\n\r\n", "400", "no port");
        refused(
            "CONNECT api.github.com:x HTTP/1.1\r\n\r\n",
            "400",
            "bad port",
        );
        refused(
            "CONNECT api.github.com:443 SPDY/3\r\n\r\n",
            "400",
            "not HTTP/1.x",
        );
        // An allowed name whose resolution is refused (the rebinding case) is a refusal too.
        let (addr, h) = proxy_once(|_, _| Err("resolves to a non-public address"));
        let (got, _s) = reply(addr, "CONNECT api.github.com:443 HTTP/1.1\r\n\r\n");
        assert!(got.starts_with("HTTP/1.1 403"), "{got}");
        assert!(h.join().unwrap().contains("non-public"));
    }

    #[test]
    fn a_header_longer_than_the_limit_is_refused() {
        let (addr, h) = proxy_once(|_, _| Err("does not resolve"));
        let long = format!(
            "CONNECT api.github.com:443 HTTP/1.1\r\nX: {}\r\n\r\n",
            "a".repeat(MAX_HEADER)
        );
        let (got, _s) = reply(addr, &long);
        assert!(got.starts_with("HTTP/1.1 400"), "{got}");
        assert!(h.join().unwrap().contains("header too long"));
    }

    fn quick(ms: u64) -> Duration {
        Duration::from_millis(ms)
    }

    /// Send `head`, then `trickle` one byte every 100 ms, and return the first line the proxy
    /// answers with (empty when it closed without one) and how long that took.
    fn trickle(addr: SocketAddr, head: &[u8], trickle: Vec<u8>) -> (String, Duration) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(head).unwrap();
        let mut w = s.try_clone().unwrap();
        std::thread::spawn(move || {
            for b in trickle {
                std::thread::sleep(quick(100));
                if w.write_all(&[b]).is_err() {
                    return;
                }
            }
        });
        let t = Instant::now();
        let mut got = Vec::new();
        let mut b = [0u8; 1];
        while !got.ends_with(b"\n") {
            match s.read(&mut b) {
                Ok(1) => got.push(b[0]),
                Ok(_) => break,
                Err(e) => panic!("no answer and no close after {:?}: {e}", t.elapsed()),
            }
        }
        (String::from_utf8(got).unwrap(), t.elapsed())
    }

    // rivet: verifies REQ-ZW-056
    #[test]
    fn a_client_that_trickles_its_request_is_cut_at_the_decision_deadline() {
        let limits = Limits {
            decide: quick(400),
            ..Limits::default()
        };
        // The request line, then one header byte every 100 ms: each read is quick, so only a
        // deadline over the whole request ends it.
        let (addr, h) = proxy_once_with(limits, |_, _| Err("does not resolve"));
        let (got, took) = trickle(
            addr,
            b"CONNECT api.github.com:443 HTTP/1.1\r\n",
            vec![b'X'; 40],
        );
        assert!(got.starts_with("HTTP/1.1 408"), "{got}");
        assert!(took < Duration::from_secs(2), "{took:?}");
        assert!(
            h.join()
                .unwrap()
                .contains("did not finish the request in time")
        );

        // The same for the ClientHello after the 200: the deadline covers both.
        let echo = TcpListener::bind("127.0.0.1:0").unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let (addr, h) = proxy_once_with(limits, move |_, _| Ok(echo_addr));
        let hello = client_hello(Some("api.github.com"));
        let (got, _) = trickle(
            addr,
            b"CONNECT api.github.com:443 HTTP/1.1\r\n\r\n",
            hello.clone(),
        );
        assert!(got.starts_with("HTTP/1.1 200"), "{got}");
        let log = h.join().unwrap();
        assert!(
            log.contains("did not send its TLS ClientHello in time"),
            "{log}"
        );
        assert!(!log.contains("\"verdict\":\"allowed\""), "{log}");
        echo.set_nonblocking(true).unwrap();
        assert!(echo.accept().is_err(), "nothing may reach the upstream");
    }

    /// An open tunnel through the proxy to a server that echoes every byte and never closes.
    fn echo_tunnel(limits: Limits) -> TcpStream {
        let echo = TcpListener::bind("127.0.0.1:0").unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let hello = client_hello(Some("api.github.com"));
        let hello_len = hello.len();
        std::thread::spawn(move || {
            let (mut c, _) = echo.accept().unwrap();
            let mut skip = vec![0u8; hello_len];
            c.read_exact(&mut skip).unwrap();
            let mut b = [0u8; 1];
            while let Ok(1) = c.read(&mut b) {
                let _ = c.write_all(&b);
            }
            // Holds the connection until the proxy closes it.
        });
        let (addr, _h) = proxy_once_with(limits, move |_, _| Ok(echo_addr));
        let (status, mut s) = reply(addr, "CONNECT api.github.com:443 HTTP/1.1\r\n\r\n");
        assert!(status.starts_with("HTTP/1.1 200"), "{status}");
        let mut blank = [0u8; 2];
        s.read_exact(&mut blank).unwrap();
        s.write_all(&hello).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s
    }

    // rivet: verifies REQ-ZW-056
    #[test]
    fn an_idle_tunnel_is_closed_and_a_busy_one_is_not() {
        let limits = Limits {
            idle: quick(1000),
            ..Limits::default()
        };
        // Busy: a byte every 100 ms or more for at least 2 s, twice the idle limit, all echoed back.
        let mut s = echo_tunnel(limits);
        for i in 0..20u8 {
            s.write_all(&[i]).unwrap();
            let mut b = [0u8; 1];
            s.read_exact(&mut b).unwrap();
            assert_eq!(b[0], i);
            std::thread::sleep(quick(100));
        }
        // Idle: nothing either way, and the proxy closes the tunnel.
        let t = Instant::now();
        let mut rest = Vec::new();
        let r = s.read_to_end(&mut rest);
        assert!(
            r.is_ok(),
            "the tunnel stayed open: {r:?} after {:?}",
            t.elapsed()
        );
        assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
    }

    /// A sink tests can read while the writer thread holds it.
    #[derive(Clone, Default)]
    struct Shared(Arc<std::sync::Mutex<Vec<u8>>>);
    impl Write for Shared {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl Shared {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    /// Wait up to two seconds for `f` to hold.
    fn eventually(mut f: impl FnMut() -> bool) -> bool {
        let t = Instant::now();
        while t.elapsed() < Duration::from_secs(2) {
            if f() {
                return true;
            }
            std::thread::sleep(quick(20));
        }
        false
    }

    // rivet: verifies REQ-ZW-056
    #[test]
    fn connections_beyond_the_limit_are_refused_and_slots_come_back() {
        let limits = Limits {
            clients: 2,
            decide: Duration::from_secs(5),
            ..Limits::default()
        };
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let sink = Shared::default();
        let log = AuditLog::start(Box::new(sink.clone()));
        let resolve: Arc<Resolve> = Arc::new(|_: &str, _: u16| Err("does not resolve"));
        std::thread::spawn(move || accept_loop(l, policy(), limits, resolve, log));
        // Two clients that send nothing hold both slots.
        let held: Vec<TcpStream> = (0..2).map(|_| TcpStream::connect(addr).unwrap()).collect();
        std::thread::sleep(quick(200));
        let (got, _s) = reply(addr, "CONNECT github.com:443 HTTP/1.1\r\n\r\n");
        assert!(got.starts_with("HTTP/1.1 503"), "{got}");
        assert!(
            eventually(|| sink.text().contains("proxy at capacity")),
            "{}",
            sink.text()
        );
        // Closing them frees the slots, so the next request is decided again.
        drop(held);
        assert!(eventually(|| {
            let (got, _s) = reply(addr, "CONNECT github.com:443 HTTP/1.1\r\n\r\n");
            got.starts_with("HTTP/1.1 403")
        }));
    }

    fn slow(_: &str, _: u16) -> Result<SocketAddr, &'static str> {
        std::thread::sleep(Duration::from_secs(1));
        Err("does not resolve")
    }

    fn fast(_: &str, _: u16) -> Result<SocketAddr, &'static str> {
        Ok("1.1.1.1:443".parse().unwrap())
    }

    // rivet: verifies REQ-ZW-056
    #[test]
    fn a_resolution_that_hangs_is_refused_at_its_deadline_and_the_hung_ones_are_capped() {
        let limits = Limits {
            resolve: quick(50),
            resolutions: 2,
            ..Limits::default()
        };
        let running = Arc::new(AtomicUsize::new(0));
        let t = Instant::now();
        for _ in 0..2 {
            assert_eq!(
                resolve_within(slow, "a", 443, &limits, &running),
                Err("name did not resolve in time")
            );
        }
        assert!(t.elapsed() < quick(500), "{:?}", t.elapsed());
        assert_eq!(
            resolve_within(fast, "a", 443, &limits, &running),
            Err("too many names still resolving")
        );
        assert!(eventually(|| running.load(Ordering::Relaxed) == 0));
        assert!(resolve_within(fast, "a", 443, &limits, &running).is_ok());
    }

    /// A sink whose first write blocks until the test lets it go.
    struct Gate(std::sync::mpsc::Receiver<()>, Shared);
    impl Write for Gate {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            let _ = self.0.recv();
            self.1.write(b)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    // rivet: verifies REQ-ZW-056
    #[test]
    fn a_stalled_audit_log_refuses_tunnels_and_counts_dropped_refusals() {
        let (open, gate) = std::sync::mpsc::channel();
        let out = Shared::default();
        let mut log = AuditLog::with(
            Box::new(Gate(gate, out.clone())),
            1,
            50,
            quick(100),
            quick(100),
        );
        // The writer takes the first line and blocks in the sink: a kept line is queued but
        // never confirmed, so it does not count.
        assert!(log.record("first".into(), false));
        std::thread::sleep(quick(100));
        let t = Instant::now();
        assert!(
            !log.record("unconfirmed".into(), true),
            "a tunnel whose record was not written"
        );
        assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
        // Its line still fills the queue, so the next kept line is refused at once.
        assert!(
            !log.record("allowed".into(), true),
            "a tunnel without its record"
        );
        assert!(
            log.record("refused".into(), false),
            "a refusal is counted, not refused"
        );
        for _ in 0..8 {
            let _ = open.send(());
        }
        assert!(
            eventually(|| out.text().contains("\"refusals\":1")),
            "{}",
            out.text()
        );
        assert!(!out.text().contains("allowed"));

        // And serve keeps its side: no record, no tunnel.
        struct Full;
        impl Audit for Full {
            fn record(&mut self, _: String, keep: bool) -> bool {
                !keep
            }
        }
        let echo = TcpListener::bind("127.0.0.1:0").unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let h = std::thread::spawn(move || {
            let (c, _) = l.accept().unwrap();
            let limits = Limits {
                idle: quick(300),
                ..Limits::default()
            };
            serve(c, &policy(), &limits, &move |_, _| Ok(echo_addr), &mut Full);
        });
        let (status, mut s) = reply(addr, "CONNECT api.github.com:443 HTTP/1.1\r\n\r\n");
        assert!(status.starts_with("HTTP/1.1 200"));
        let mut blank = [0u8; 2];
        s.read_exact(&mut blank).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(&client_hello(Some("api.github.com"))).unwrap();
        h.join().unwrap();
        let mut rest = Vec::new();
        let _ = s.read_to_end(&mut rest);
        assert!(rest.is_empty());
        // The upstream was dialled (the record comes after the connect) but got no byte.
        let (mut up, _) = echo.accept().unwrap();
        up.set_read_timeout(Some(quick(200))).unwrap();
        let mut b = [0u8; 1];
        assert!(
            !matches!(up.read(&mut b), Ok(1)),
            "a byte left without its record"
        );
    }

    // rivet: verifies REQ-ZW-056
    #[test]
    fn refusal_lines_are_rate_limited_and_the_rest_counted() {
        let out = Shared::default();
        let mut log = AuditLog::with(Box::new(out.clone()), 100, 2, quick(200), quick(500));
        for i in 0..5 {
            assert!(log.record(format!("refused {i}"), false));
        }
        assert!(log.record("allowed".into(), true));
        assert!(
            eventually(|| out.text().contains("\"refusals\":3")),
            "{}",
            out.text()
        );
        let text = out.text();
        assert_eq!(text.matches("refused ").count(), 2, "{text}");
        assert!(
            text.contains("allowed"),
            "kept lines are never rate limited: {text}"
        );
    }

    /// A sink whose every write fails, as on a full disk.
    struct Broken;
    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(ErrorKind::StorageFull.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(ErrorKind::StorageFull.into())
        }
    }

    // rivet: verifies REQ-ZW-056
    #[test]
    fn a_kept_line_the_sink_could_not_write_does_not_count() {
        let mut log = AuditLog::with(Box::new(Broken), 8, 50, quick(100), quick(500));
        assert!(!log.record("allowed".into(), true));
        assert!(log.record("refused".into(), false));
    }

    // rivet: verifies REQ-ZW-056
    #[test]
    fn a_client_that_sends_but_never_reads_is_closed_once_writes_stall() {
        let limits = Limits {
            idle: quick(400),
            ..Limits::default()
        };
        // The upstream reads whatever arrives and writes without pause, and reports when
        // its writes fail, which happens once the proxy closes the tunnel.
        let up = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_addr = up.local_addr().unwrap();
        let (closed, gone) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let (mut c, _) = up.accept().unwrap();
            let mut r = c.try_clone().unwrap();
            std::thread::spawn(move || {
                let mut b = [0u8; 4096];
                while let Ok(1..) = r.read(&mut b) {}
            });
            let chunk = vec![0u8; 64 * 1024];
            while c.write_all(&chunk).is_ok() {}
            let _ = closed.send(());
        });
        let (addr, _h) = proxy_once_with(limits, move |_, _| Ok(up_addr));
        let (status, mut s) = reply(addr, "CONNECT api.github.com:443 HTTP/1.1\r\n\r\n");
        assert!(status.starts_with("HTTP/1.1 200"), "{status}");
        s.write_all(&client_hello(Some("api.github.com"))).unwrap();
        // A byte every 100 ms keeps the tunnel from looking idle; nothing is ever read.
        let mut w = s.try_clone().unwrap();
        std::thread::spawn(move || {
            while w.write_all(b"x").is_ok() {
                std::thread::sleep(quick(100));
            }
        });
        assert!(
            gone.recv_timeout(Duration::from_secs(5)).is_ok(),
            "the tunnel stayed open behind a client that does not read"
        );
        drop(s);
    }

    // rivet: verifies REQ-ZW-056
    #[test]
    fn concurrent_lookups_never_pass_the_resolution_cap() {
        let limits = Limits {
            resolve: quick(50),
            resolutions: 2,
            ..Limits::default()
        };
        let running = Arc::new(AtomicUsize::new(0));
        let start = Arc::new(std::sync::Barrier::new(32));
        let started: Vec<_> = (0..32)
            .map(|_| {
                let (running, start) = (running.clone(), start.clone());
                std::thread::spawn(move || {
                    start.wait();
                    resolve_within(slow, "a", 443, &limits, &running)
                })
            })
            .collect();
        let timed_out = started
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|r| *r == Err("name did not resolve in time"))
            .count();
        assert!(timed_out <= 2, "{timed_out} lookups ran with a cap of 2");
    }
}
