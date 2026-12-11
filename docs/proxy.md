# Egress proxy

`zwinger proxy` is the first part of filtering by host name (REQ-ZW-054, #14). It is an HTTP CONNECT proxy that lets a session reach exact host names on port 443, and nothing else. It runs outside every session. Its allow list comes from whoever starts it, never from the session it serves.

```sh
zwinger proxy --listen 127.0.0.1:8443 --allow api.github.com --allow crates.io --log proxy.jsonl
```

On Linux, `zwinger run` with `network.allow` in the profile starts the proxy itself, outside the session, and the session has no other route to the network (docs/linux.md, "Host names"). On macOS, `zwinger run` with `network.allow` starts it as well: before the session starts, zwinger binds the proxy to an unused 127.0.0.1 port and forks. The parent stays outside the session and serves the proxy. The child becomes the session, and Seatbelt lets it connect to that one port and no other address. The child execs only after the parent says the proxy serves; otherwise it exits 78 without running the command. The session gets `HTTPS_PROXY` and `HTTP_PROXY` naming that port, and `NO_PROXY=localhost,127.0.0.1,::1`. A program that ignores them gets no network. The proxy ends with the session. `zwinger proxy` can still be started separately and reached through `network.allow_loopback_ports`.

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
| A request or ClientHello not complete 10 s after the connection opened, however steadily its bytes arrive | 408, or connection closed after the 200 |
| A connection while 64 are already served | 503, logged as "proxy at capacity" |
| An allowed name that does not resolve within 5 s, or any name while 16 resolutions are still running | 403 |

A non-public address is anything outside global unicast. That means loopback, private, link-local, carrier-grade NAT, documentation and benchmarking ranges, multicast and broadcast. In IPv6 only 2000::/3 counts, minus blocks that carry or stand in for another address: Teredo, 6to4, NAT64 and IPv4-compatible addresses are refused. An IPv4-mapped IPv6 address is judged as the IPv4 address it carries.

Nothing reaches the upstream before that ClientHello check passes, so an allowed name cannot front for another site served from the same address by naming it in TLS. The proxy connects to the address it checked; it does not resolve the name a second time, so a name cannot be re-pointed at an internal address between the check and the connection.

The proxy listens only on a loopback address. `--listen 0.0.0.0:PORT` is refused, so starting it cannot expose an open proxy to the network.

## Limits

What one client can cost the proxy is bounded, and every bound fails closed (REQ-ZW-056): a client that reaches one is refused or disconnected, never relayed without the checks.

- At most 64 connections at once. One more is answered 503 and closed.
- 10 s from accept to a decision, over the request and the ClientHello together, so a client cannot hold a connection by sending one byte at a time.
- An open tunnel with no bytes in either direction for 5 minutes is closed, and so is one whose writes to either side have made no progress for 5 minutes, such as a client that sends but never reads.
- 5 s for a name to resolve. The system resolver cannot be cancelled, so a lookup past its deadline keeps running; while 16 are running, names are refused.
- About 64 KiB of buffers and a 256 KiB stack per connection.
- When `accept` fails, for example because the proxy is out of descriptors, it waits 100 ms instead of spinning.

## Audit log

Every decision is one JSON line, appended to `--log FILE` or written to stderr:

```json
{"schema":"zwinger.proxy.v1","time":1764820000,"host":"api.github.com","port":443,"verdict":"allowed"}
{"schema":"zwinger.proxy.v1","time":1764820001,"host":"example.com","port":443,"verdict":"refused","reason":"host not allowed"}
{"schema":"zwinger.proxy.v1","time":1764820002,"verdict":"unlogged","refusals":412}
```

Lines go to one writer thread through a queue of 1024, so a slow log never stalls a decision. An allowed tunnel opens only once the writer has written and flushed its line and confirmed it within 2 s; when the queue is full, the write fails or the confirmation is late, the tunnel is closed instead. Refusals are written at most 50 per second; the rest, and refusals that found the queue full, are counted in one `unlogged` line per second, so a session that floods refusals cannot fill the disk at its own pace.

## What it does not do

- It reads only the server name in the ClientHello, not the encrypted stream after it. A CDN that routes by the HTTP `Host` header inside TLS can still be used to reach another of its customers; an allowed host on a shared CDN is trusted that far.
- Encrypted server names are refused by extension number: ECH (0xfe0d, and the 0xfe00 to 0xfe0f block its drafts used) and ESNI (0xffce). An encrypted-name extension under a new number would pass. The proxy does not refuse unknown extensions, because clients add new ones and random GREASE values routinely, and an allow-list would refuse ordinary clients.
- It checks the first ClientHello only. After a HelloRetryRequest, TLS 1.3 requires the second ClientHello to carry the same server name, but the proxy relies on the server to enforce that rather than checking it.
- It does not stop a session that connects to the network directly. That is Seatbelt's network rules on macOS, which allow only the proxy's port, and the session's network namespace on Linux.
- It does not cap bandwidth. All sessions that share one `zwinger proxy` share its 64 connections, and a session can hold all of them, so run one proxy per session where sessions must not starve each other. `zwinger run` on Linux starts one per session.
- An allowed line is flushed to the file before its tunnel opens, but not synced to disk: a host crash can still lose it.
