# Egress proxy

`zwinger proxy` is the first part of filtering by host name (REQ-ZW-054, #14). It is an HTTP CONNECT proxy that lets a session reach exact host names on port 443, and nothing else. It runs outside every session. Its allow list comes from whoever starts it, never from the session it serves.

```sh
zwinger proxy --listen 127.0.0.1:8443 --allow api.github.com --allow crates.io --log proxy.jsonl
```

A session reaches it through the profile's loopback grant (`network.allow_loopback_ports: [8443]` on macOS) and an `HTTPS_PROXY=http://127.0.0.1:8443` setting for the agent. On Linux, routing a session's traffic through the proxy needs the network namespace of #14, which has not landed yet. Until then the proxy filters only clients that choose to use it.

## What it refuses

| Request | Answer |
|---|---|
| Any method other than CONNECT, so no plain-HTTP request leaves unencrypted | 405 |
| A malformed request line (no port, a bad port, not HTTP/1.x), or a header longer than 8 KiB | 400 |
| An IP literal, so the name check cannot be skipped | 403 |
| A host not in the allow list (exact match, case-insensitive, trailing dot ignored), or a port other than 443 | 403 |
| A name that resolves to any non-public address, even once among public ones | 403 |
| After the 200, a first TLS record that is not a ClientHello naming the same host (a different server name, none, a ClientHello split over records, or an encrypted server name: ECH or ESNI, whose outer name the client chooses freely) | connection closed |
| An allowed name whose public address does not accept the connection | connection closed, logged as "upstream did not accept the connection" |

A non-public address is anything outside global unicast. That means loopback, private, link-local, carrier-grade NAT, documentation and benchmarking ranges, multicast and broadcast. In IPv6 only 2000::/3 counts, minus blocks that carry or stand in for another address: Teredo, 6to4, NAT64 and IPv4-compatible addresses are refused. An IPv4-mapped IPv6 address is judged as the IPv4 address it carries.

Nothing reaches the upstream before that ClientHello check passes, so an allowed name cannot front for another site served from the same address by naming it in TLS. The proxy connects to the address it checked; it does not resolve the name a second time, so a name cannot be re-pointed at an internal address between the check and the connection.

The proxy listens only on a loopback address. `--listen 0.0.0.0:PORT` is refused, so starting it cannot expose an open proxy to the network.

## Audit log

Every decision is one JSON line, appended to `--log FILE` or written to stderr:

```json
{"schema":"zwinger.proxy.v1","time":1764820000,"host":"api.github.com","port":443,"verdict":"allowed"}
{"schema":"zwinger.proxy.v1","time":1764820001,"host":"example.com","port":443,"verdict":"refused","reason":"host not allowed"}
```

## What it does not do

- It reads only the server name in the ClientHello, not the encrypted stream after it. A CDN that routes by the HTTP `Host` header inside TLS can still be used to reach another of its customers; an allowed host on a shared CDN is trusted that far.
- Encrypted server names are refused by extension number: ECH (0xfe0d, and the 0xfe00 to 0xfe0f block its drafts used) and ESNI (0xffce). An encrypted-name extension under a new number would pass. The proxy does not refuse unknown extensions, because clients add new ones and random GREASE values routinely, and an allow-list would refuse ordinary clients.
- It checks the first ClientHello only. After a HelloRetryRequest, TLS 1.3 requires the second ClientHello to carry the same server name, but the proxy relies on the server to enforce that rather than checking it.
- It does not stop a session that connects to the network directly. That is the profile's `network` section on macOS, and the namespace of #14 on Linux.
- It does not cap bandwidth or connection counts.
