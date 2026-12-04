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

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

/// The one port a tunnel may go to.
pub const PORT: u16 = 443;
/// The most header bytes read before the request is refused.
const MAX_HEADER: usize = 8 * 1024;

/// Exact host names, lower-case, without a trailing dot.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policy {
    allow: Vec<String>,
}

impl Policy {
    /// The allow list, each name checked as the profile checks `network.allow`.
    pub fn new(hosts: &[String]) -> Result<Policy, String> {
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

/// Serve one client connection: read the request, decide, and either refuse it or relay bytes
/// both ways until either side closes. `resolve` and `log` are parameters so tests can point
/// an allowed name at a local server and read the audit lines.
pub fn serve(
    client: TcpStream,
    policy: &Policy,
    resolve: &dyn Fn(&str, u16) -> Result<SocketAddr, &'static str>,
    log: &mut dyn Write,
) {
    let _ = client.set_read_timeout(Some(Duration::from_secs(10)));
    let Ok(reader_side) = client.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(reader_side);
    let mut client = client;
    let (host, port, verdict) = match read_request(&mut reader) {
        Ok((host, port)) => {
            let v = decide(policy, &host, port).and_then(|()| resolve(&host, port));
            (host, port, v.map_err(|why| (why, "403 Forbidden")))
        }
        Err(why) => {
            let status = match why {
                "only CONNECT is allowed" => "405 Method Not Allowed",
                "IP literal" => "403 Forbidden",
                _ => "400 Bad Request",
            };
            (String::new(), 0, Err((why, status)))
        }
    };
    // One write per line, so lines from concurrent connections never interleave.
    let mut audit = |verdict: Result<(), &str>| {
        let _ = log.write_all(format!("{}\n", audit_line(&host, port, verdict)).as_bytes());
    };
    let addr = match verdict {
        Ok(a) => a,
        Err((why, status)) => {
            audit(Err(why));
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
        Err(why) => {
            audit(Err(why));
            return;
        }
    };
    // Connect to the address that was checked, not to a second resolution of the name.
    let Ok(mut upstream) = TcpStream::connect_timeout(&addr, Duration::from_secs(10)) else {
        audit(Err("upstream did not accept the connection"));
        return;
    };
    audit(Ok(()));
    // The ClientHello, then any bytes the client sent after it that are already buffered.
    let early = reader.buffer().to_vec();
    if upstream.write_all(&hello).is_err()
        || (!early.is_empty() && upstream.write_all(&early).is_err())
    {
        return;
    }
    let _ = client.set_read_timeout(None);
    let (Ok(mut up_read), Ok(mut client_write)) = (upstream.try_clone(), client.try_clone()) else {
        return;
    };
    let down = std::thread::spawn(move || {
        let _ = std::io::copy(&mut up_read, &mut client_write);
        let _ = client_write.shutdown(std::net::Shutdown::Write);
    });
    let mut client_read = reader.into_inner();
    let _ = std::io::copy(&mut client_read, &mut upstream);
    let _ = upstream.shutdown(std::net::Shutdown::Write);
    let _ = down.join();
}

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

/// The audit log shared by every connection: each `write` goes to the sink whole, under the
/// lock, so one connection's line is never split by another's.
#[derive(Clone)]
pub struct SharedLog(std::sync::Arc<std::sync::Mutex<Box<dyn Write + Send>>>);

impl SharedLog {
    pub fn new(sink: Box<dyn Write + Send>) -> SharedLog {
        SharedLog(std::sync::Arc::new(std::sync::Mutex::new(sink)))
    }
}

impl Write for SharedLog {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut sink = self.0.lock().unwrap_or_else(|p| p.into_inner());
        sink.write_all(buf)?;
        sink.flush()?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Listen on `addr`, which must be a loopback address, and serve each connection on its own
/// thread with real DNS through `resolve_public`. Returns only when the listener fails.
pub fn listen(addr: SocketAddr, policy: Policy, log: SharedLog) -> Result<(), String> {
    if !addr.ip().is_loopback() {
        return Err(format!(
            "proxy: {addr} is not a loopback address; the proxy listens only where the host's own sessions reach it"
        ));
    }
    let listener =
        std::net::TcpListener::bind(addr).map_err(|e| format!("proxy: bind {addr}: {e}"))?;
    let policy = std::sync::Arc::new(policy);
    for conn in listener.incoming() {
        let Ok(client) = conn else { continue };
        let (policy, mut log) = (policy.clone(), log.clone());
        std::thread::spawn(move || serve(client, &policy, &resolve_public, &mut log));
    }
    Err("proxy: the listener stopped".into())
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
    use std::net::TcpListener;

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
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let h = std::thread::spawn(move || {
            let (c, _) = l.accept().unwrap();
            let mut log = Vec::new();
            serve(c, &policy(), &resolve, &mut log);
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
}
