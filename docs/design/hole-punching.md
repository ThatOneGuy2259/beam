# Design: hole punching over UDP

Status: implemented for issue #5. docs/PROTOCOL.md sections 3.7 to 3.9 and 4.11 are the specification; where they differ from this document, they win. The implementation differs from this proposal in these ways:

- `GET /v1/peers` doesn't echo `punch`. A sender just tries, and the server's 404 says the device doesn't answer punch requests.
- The app shows "Waiting" while it punches. A separate status would have changed the saved history format.
- There are no punch test vectors yet, and the in-process NAT simulator (section 10.4) isn't built. Loopback tests cover the protocol end to end.
- Tests point the CLI at local STUN servers with the `BEAM_STUN` environment variable, not a hidden `--stun` option.

The original proposal follows.

## 1. Summary

When a send can't use the LAN or a mapped TCP port, the sender asks the receiver, through the discovery server, to punch a UDP path. Each device opens a fresh UDP socket and learns its public endpoint from a STUN server. The two devices swap endpoints through the server inside a Noise IK handshake, so the server relays only ciphertext and never sees the endpoints. Both devices then send small authenticated probe packets to each other until one gets through. The sender opens a QUIC connection on the same socket and runs the unchanged section 4 exchange (offer, reply, transfer key, frames, acknowledgement) on one QUIC stream. Noise authenticates both devices inside that stream, so the QUIC certificates are throwaway and never trusted. If no path opens within 20 seconds, the sender tells the user and nothing is sent.

Terms used below:

- **S** is the sending device. It becomes the QUIC client.
- **R** is the receiving device. It becomes the QUIC server.
- **Endpoint** is an IPv4 address and UDP port.
- **Punch socket** is the UDP socket a device opens for one punch attempt. STUN, probes and QUIC all use it.

## 2. Constraints and decisions this design follows

- Path order for a send: same LAN, then the mapped TCP port from #4, then hole punching, then give up. There is no relay.
- STUN discovers public UDP endpoints. Cloudflare's server is primary and Google's `stun.l.google.com:19302` is the fallback.
- Coordination goes through the existing HTTP discovery server at `https://beam-discovery.mmccann.dev`. It sits behind a Cloudflare tunnel that carries HTTP only, so it can't receive UDP and can't act as a STUN server. The issue text says devices learn their UDP address "from the discovery server"; that is not possible behind the tunnel, so STUN replaces it.
- The server has no push channel. Devices poll.
- Discovery is opt-in: CLI `--server`, app setting "Find people over the internet". Without it, a device neither sends nor answers punch requests.
- No code, Cargo file, `README.md` or `docs/PROTOCOL.md` changes in this branch. Section 9 lists what the implementation will change.

## 3. Learning the public UDP endpoint

### 3.1 STUN servers

Cloudflare's documentation, https://developers.cloudflare.com/realtime/turn/, lists STUN over UDP at `stun.cloudflare.com`, port `3478/udp`. Its FAQ, https://developers.cloudflare.com/realtime/turn/faq/, says "Cloudflare's STUN service at `stun.cloudflare.com` is free and unlimited" and that `turn.cloudflare.com` "will also respond to binding requests". Neither page mentions credentials for STUN. On 2026-12-08 the two names resolved to different IPv4 addresses, 162.159.207.0 and 141.101.90.1.

The client uses three servers, all on UDP:

| Role | Server |
|---|---|
| Primary | `stun.cloudflare.com:3478` |
| Second destination, used only to detect port-changing NATs | `turn.cloudflare.com:3478` |
| Fallback when neither Cloudflare server answers | `stun.l.google.com:19302` |

Using `turn.cloudflare.com` as the second destination keeps every STUN request with one operator in the normal case. Open question 3 asks whether that is acceptable.

### 3.2 The request

A new module, `beam-proto/src/stun.rs`, implements a STUN binding request by hand from RFC 8489. It is about 100 lines and needs no new crate.

- The request is 20 bytes: type `0x0001`, length 0, magic cookie `0x2112A442`, and a random 12-byte transaction ID. It carries no attributes. In particular it has no `SOFTWARE` attribute, so the request doesn't name Beam.
- A valid response has type `0x0101`, the same cookie and transaction ID, and comes from the address the request went to. The client reads `XOR-MAPPED-ADDRESS` (`0x0020`), and `MAPPED-ADDRESS` (`0x0001`) only if the first is absent. It accepts only an IPv4 family. It ignores every other attribute and every other datagram.
- Host names are resolved with the system resolver at each attempt. Only IPv4 results are used, because discovery is IPv4 only.

### 3.3 Which socket, and how often

STUN runs on the punch socket itself, because the endpoint it reports belongs to that socket's NAT mapping. A different socket would get a different mapping.

Each punch attempt opens a new punch socket bound to `0.0.0.0:0` and queries STUN once. There is no periodic STUN and no long-lived UDP socket. A fresh socket per attempt means a fresh NAT mapping that is seconds old when used, and a device that never punches never contacts a STUN server. Once QUIC runs on the socket, QUIC keep-alives hold the mapping open.

Timing, as constants in `stun.rs`:

- Send to the primary and the second Cloudflare destination at the same time, at 0 ms, again at 500 ms and again at 1,500 ms.
- Stop when both have answered, or at 2,500 ms (`STUN_TIMEOUT`).
- If neither answered, query Google on the same schedule with its own 2,500 ms limit.
- If nothing answered, the attempt fails with "UDP is blocked on this network".

### 3.4 NATs that change ports per destination

RFC 4787 calls this address-dependent or address-and-port-dependent mapping. With such a NAT, the port the peer must reach is not the port STUN saw, so plain punching usually fails.

The client compares the mapped ports from the two Cloudflare destinations, which differ in both IP address and port:

| Result | `nat` value |
|---|---|
| Both answered with the same endpoint | `"fixed"` |
| Both answered, ports or addresses differ | `"varies"` |
| Only one answered, or only Google answered | `"unknown"` |

Each side sends its `nat` value to the other. Punching still works when only one side is `"varies"` and the other side's NAT filters by address rather than by address and port, because the probes and acknowledgements go to the observed source address of whatever arrives (section 5.3). So the rule is:

- Both sides `"varies"`: give up at once with "both networks change ports per connection, so a direct path can't be opened".
- Otherwise: try.

Port prediction, sending to a range of guessed ports, is out of scope.

## 4. Coordination through the discovery server

### 4.1 Why a Noise handshake

The two devices need to swap endpoints through a server that anyone can post to and read from. They also need a shared key to authenticate probes. Beam already has the tool for this: a Noise IK handshake, initiated by S to R's known static key. Message 1 carries S's endpoint, message 2 carries R's. The server relays the two messages as opaque hex.

This gives:

- R learns S's static key and can apply its contacts policy before doing anything visible on the network.
- Only R can read S's endpoint, and only S can read R's.
- The server and other readers can't tell who S is, because message 1 encrypts S's static key.
- Forged requests and answers fail Noise authentication.
- Both sides end with transport keys for the probes, with forward secrecy from the ephemeral keys.

The punch handshake uses the same pattern as section 4.1 of the spec, `Noise_IK_25519_ChaChaPoly_BLAKE2s`, with a different prologue so that a punch message can never be confused with a transfer message 1:

```
prologue = "BEAM02-punch" (12 ASCII bytes) || punch_id (16 bytes)
```

The same low-order checks as section 4.1 apply to both ephemeral keys and to S's decrypted static key.

### 4.2 The token and the punch ID

S makes a random 16-byte `token` for each attempt and computes:

```
punch_id = BLAKE3(token)[0..16]
```

`punch_id` is public. It names the attempt on the server and in probe packets, and the prologue binds it into the handshake. `token` travels only inside message 1. R proves to the server that it decrypted message 1 by presenting `token` with its answer. This stops anyone who reads R's mailbox from answering in R's place, which would otherwise let them block the real answer.

### 4.3 Payloads

Message 1 payload, a JSON object of at most 512 bytes:

```json
{"token":"6b1f0c2a9e4d4b7f8a3c5e7d9f1b2c4d","udp":"203.0.113.7:61234","local":["192.168.1.20:61234"],"nat":"fixed","sent_at":1765200000}
```

| Field | Meaning |
|---|---|
| `token` | 32 lowercase hex characters. R MUST check that `BLAKE3(token)[0..16]` equals the `punch_id` in the prologue |
| `udp` | S's public endpoint from STUN |
| `local` | Up to 2 private IPv4 endpoints of the punch socket, for two devices behind the same public address. May be empty |
| `nat` | `"fixed"`, `"varies"` or `"unknown"`, section 3.4 |
| `sent_at` | Unix time in seconds on S's clock |

Message 2 payload, at most 512 bytes, is either an endpoint:

```json
{"udp":"198.51.100.4:50122","local":[],"nat":"fixed"}
```

or a refusal:

```json
{"error":"contacts_only"}
```

Refusal codes: `"contacts_only"` (R accepts internet transfers only from saved contacts), `"busy"` (R has too many attempts running), `"no_udp"` (R's STUN failed). A refusal is authenticated, because it is inside message 2, so S can show it as a fact rather than a claim.

### 4.4 HTTP endpoints

All bodies are JSON, all errors use the existing `{"error": "<reason>"}` shape, and every response carries `Cache-Control: no-store` so the Cloudflare edge never caches a mailbox. The 4,096-byte body limit of section 3.5 applies. `msg` fields are lowercase hex of the raw Noise message, at most 1,024 bytes before encoding.

**Register gains a capability.** `POST /v1/register` accepts an optional `"punch": true`. `GET /v1/peers` echoes it as `"punch": true` on the entry. A sender tries punching only to peers that advertise it. Today's server and clients ignore unknown fields, so this needs no new API version.

**Post a request.** `POST /v1/punch`

```json
{"punch_id":"0f3a9c1e5b7d2f4a6c8e0b1d3f5a7c9e","to":"b62d0dc0ab0c851a6e34e79d1f3f15d3","msg":"<hex of message 1>"}
```

Response `200 {"ttl_secs":30}`.

| Status | Meaning |
|---|---|
| 400 | Bad JSON, bad hex, or a field breaks its rule |
| 404 | `to` is not registered with `"punch": true` |
| 409 | `punch_id` is already in use |
| 413 | Body over 4,096 bytes |
| 429 | `to` already has 8 live requests, or this client IP has posted 8 live requests |
| 503 | The server holds 10,000 live requests |

**Read a mailbox.** `GET /v1/punch/for/<id>` returns the unanswered, unexpired requests for that device, oldest first:

```json
{"requests":[{"punch_id":"0f3a9c1e5b7d2f4a6c8e0b1d3f5a7c9e","msg":"<hex>","age_ms":1200}]}
```

Reading does not remove anything. Anyone can read any mailbox. What they learn is that someone wants to reach that device, and when.

**Answer.** `POST /v1/punch/answer`

```json
{"token":"6b1f0c2a9e4d4b7f8a3c5e7d9f1b2c4d","msg":"<hex of message 2>"}
```

The server computes `BLAKE3(token)[0..16]`, finds the live request with that `punch_id`, and stores the answer on it. `200 {}` on success, `404` if no live request matches, `409` if it already has an answer.

**Read the answer.** `GET /v1/punch/<punch_id>` returns `{"answer":"<hex>"}` or `{"answer":null}`, or `404` once the request has expired.

### 4.5 What the server stores

One record per live request: `punch_id`, `to`, the poster's IP address (for the per-IP limit only), `msg`, the optional answer `msg`, and the time it was posted. A record expires 30 seconds (`PUNCH_TTL`) after it was posted, answered or not. At most 10,000 records of at most about 2.2 KB each bound the memory to about 22 MB. The server never logs `msg` contents. It holds no state about punching beyond these records, and it opens no connection to any client for punching.

### 4.6 Polling

- R polls `GET /v1/punch/for/<own id>` every 2 seconds (`PUNCH_POLL_EVERY`) while discovery is on. The app already polls `/v1/peers` at that interval. `beam receive --server` starts the same poll.
- S polls `GET /v1/punch/<punch_id>` every 500 ms (`ANSWER_POLL_EVERY`) during its own attempt only, for at most 8 seconds (`ANSWER_TIMEOUT`), which is at most 16 requests per attempt.
- Expected delay from request to answer: up to 2 s of R's poll interval, plus R's STUN time, plus two HTTP round trips. Usually 1 to 4 seconds.

Long polling would cut that delay but would hold one of the server's 4 worker threads per waiting client. Section 11, question 7, covers it.

### 4.7 Agreeing when to start

The issue asks for a server message that tells both devices to start at the same moment. That isn't needed with this procedure. R starts probing as soon as it has posted its answer. S starts as soon as it reads the answer. Both keep probing for several seconds, so the gap of up to about 0.5 s between them doesn't matter. R's early probes are dropped by S's NAT, but they open R's own NAT toward S, which is the point. Then S's probes get in, and R's acknowledgements get back through the mapping S's probes created.

## 5. The punching procedure

### 5.1 Probe packets

A probe packet is 47 bytes:

| Bytes | Content |
|---|---|
| 6 | Magic: ASCII `BEAMP2` |
| 16 | `punch_id` |
| 8 | `u64` nonce, little-endian. Each side counts from 0 and never repeats a nonce |
| 17 | Noise transport message: one encrypted type byte and a 16-byte tag |

Type `0x01` is a probe and `0x02` is an acknowledgement. Both sides switch their completed punch handshake into snow's `StatelessTransportState`, which takes an explicit nonce in `write_message(nonce, payload, out)` and `read_message(nonce, payload, out)`, so lost and reordered datagrams don't break decryption. Each direction has its own key, so a packet reflected back to its sender fails to decrypt.

### 5.2 Steps

S, after the mapped TCP port has failed (section 8):

1. Open a punch socket on `0.0.0.0:0`. Run STUN (section 3). On failure, stop with "UDP is blocked on this network".
2. Make `token` and `punch_id`. Build Noise message 1 with the payload of section 4.3. `POST /v1/punch`.
3. Poll for the answer every 500 ms for up to 8 s. No answer: stop with "their device didn't answer".
4. Authenticate message 2. A refusal: stop and show it. Both `nat` values `"varies"`: stop (section 3.4).
5. Probe the candidates (section 5.3) until the first valid packet from R arrives, for at most 6 s (`PROBE_WINDOW`). Answer every valid probe with an acknowledgement to its source address.
6. On the first valid probe or acknowledgement from R, lock onto its source address and stop probing.
7. Hand the punch socket to quinn as a client endpoint and connect to the locked address. The QUIC handshake has 5 s (`QUIC_HANDSHAKE_TIMEOUT`).
8. Open one bidirectional stream and run section 4 of the spec on it (section 6).

R, for each new request in its mailbox:

1. Skip `punch_id`s it has already handled. Read message 1 with the punch prologue. Drop it silently if Noise fails, if the token doesn't match `punch_id`, if `sent_at` is more than 10 minutes from R's clock, or if the hash of message 1 is in R's punch replay cache.
2. Apply policy to S's now-authenticated static key. If R accepts internet transfers only from contacts and S isn't one, answer `{"error":"contacts_only"}` and stop. If R already runs 2 attempts (`MAX_PUNCH_ATTEMPTS`), or ran one for the same key in the last 10 s, answer `{"error":"busy"}`.
3. Open a punch socket and run STUN. On failure answer `{"error":"no_udp"}`.
4. Build message 2 with its endpoint and `POST /v1/punch/answer`.
5. Probe the candidates at once, for at most 8 s (`PROBE_WINDOW` plus S's polling slack). Answer every valid probe with an acknowledgement to its source address.
6. Lock onto an address when either an acknowledgement arrives from S, or a datagram that is not a probe arrives from an address that has already sent a valid probe. The second case means S has already switched to QUIC and the datagram is its first Initial packet; R drops it and S resends it after its probe timeout of about 1 s.
7. Hand the socket to quinn as a server endpoint. Accept one connection, only from the locked address; call `Incoming::ignore()` for any other. Wait 5 s for it.
8. Read the offer from the first bidirectional stream, exactly as from a TCP connection today.

Why the asymmetry: S switches on any packet from R, which proves R can reach S. R waits for proof that S has seen its packets, so that S isn't left probing a socket that quinn now owns. If R's acknowledgement is lost, S's QUIC Initial acts as the acknowledgement.

### 5.3 Candidates and probe timing

The candidate list for the peer is its `udp` endpoint. When both sides report the same public IP address, the peer's `local` endpoints come first, because the two devices are behind one NAT that may not support hairpinning. The list has at most 3 entries. An address that has sent a valid packet joins the list.

Each side sends a probe to every candidate every 100 ms for the first second, then every 250 ms. That is at most 38 probes per candidate in a full window, about 1.8 KB.

### 5.4 Time limits

| Constant | Value | Applies to |
|---|---|---|
| `STUN_TIMEOUT` | 2.5 s per STUN round, Cloudflare then Google | Both |
| `ANSWER_TIMEOUT` | 8 s | S waiting for message 2 |
| `PROBE_WINDOW` | 6 s for S, 8 s for R | Probing |
| `QUIC_HANDSHAKE_TIMEOUT` | 5 s | QUIC connect or accept |
| `PUNCH_DEADLINE` | 20 s | S's whole attempt, from step 1 to an open stream |
| `PUNCH_TTL` | 30 s | Server records |

The parts add up to more than 20 s in the worst case, so `PUNCH_DEADLINE` is the binding limit. The user sees the failure message no later than 20 s after punching starts.

## 6. Transport over UDP

### 6.1 Choice: QUIC with quinn

Beam needs a reliable, ordered byte stream with congestion control over the punched UDP path. The candidates:

| Option | For | Against |
|---|---|---|
| quinn | Pure Rust. Mature. Can take an existing `std::net::UdpSocket` through `Endpoint::new`. Has keep-alives, idle timeouts, path MTU discovery and Cubic congestion control | Needs an async runtime (tokio) and rustls. Adds TLS encryption under Beam's own |
| quinn-proto alone | Same protocol engine with no I/O and no tokio | Beam would write the event loop, timers and pacing itself. That is the hard part quinn already does |
| quiche (Cloudflare) | Fast, used in production by Cloudflare | Builds BoringSSL from C with cmake. Sans-I/O, so the event loop is again Beam's job |
| s2n-quic (AWS) | Mature | Tokio plus aws-lc, a larger C dependency. Less control over the socket |
| A custom reliable UDP protocol, or KCP | No TLS layer | Beam would own retransmission and congestion control and their bugs. KCP's congestion behaviour is not standard |
| TCP simultaneous open | Reuses the TCP code | Works through few NATs. The issue already rules it out |

Recommendation: quinn. The version on docs.rs on 2026-12-08 is 0.11.12. Its default features are `bloom`, `log`, `platform-verifier`, `runtime-tokio`, `rustls-ring` and `ring`. Beam doesn't need `platform-verifier` or `bloom`, so the dependency should be:

```toml
quinn = { version = "0.11", default-features = false, features = ["runtime-tokio", "rustls-ring"] }
```

plus `rustls` with the ring provider (for the certificate verifier types), `rcgen` (for the throwaway certificate) and `tokio` with `rt`, `net` and `time`. Exact versions get pinned when implementing. `ring` adds a C and assembly build step; today the workspace uses `native-tls` for HTTPS and has no ring.

### 6.2 How quinn fits a threaded, blocking codebase

Beam has no async code. Every transfer runs on plain threads with `std::io::Read` and `Write`. A new module, `beam-proto/src/quic.rs`, keeps tokio inside it:

- One tokio runtime per process, created on first use, with 2 worker threads.
- `Endpoint::new(EndpointConfig::default(), server_config, socket, Arc::new(TokioRuntime))` takes the punch socket. It is called inside `runtime.enter()`, and the socket is set non-blocking first.
- The stream halves are wrapped in two types that implement `Read` and `Write` by calling `runtime.block_on` on quinn's `RecvStream` and `SendStream` from the calling thread. Read timeouts use `tokio::time::timeout`. `tokio_util::io::SyncIoBridge` is an equivalent ready-made option.
- quinn delivers data only while the endpoint lives, so the code must not drop the endpoint before the peer has the last bytes. R calls `SendStream::finish()` after the acknowledgement and then `Endpoint::wait_idle()` with a 2 s cap. S closes the connection with code 0 after it has read the acknowledgement.

### 6.3 Running section 4 over QUIC

One QUIC connection carries one transfer, as one TCP connection does today.

- S opens one bidirectional stream. The bytes on it are exactly the bytes section 4 puts on a TCP connection: `BEAM02`, length, Noise message 1, R's reply, the key record, the frames and the acknowledgement.
- The Noise IK handshake, the transfer key and the AEGIS-128L frame encryption run unchanged on top. QUIC only replaces TCP.
- Closing a TCP connection becomes closing the QUIC connection. Either side aborts with application error code 1. The other side treats a lost connection as a failure, as with TCP in section 4.10.
- ALPN is `beam02`. The server name passed to `connect` is `beam`.
- Transport settings: `keep_alive_interval` 5 s and `max_idle_timeout` 30 s. The keep-alives hold the NAT mapping open while R's user takes up to 120 s to decide. Stream and connection receive windows start at 16 MiB and 32 MiB, because a frame is up to 4 MiB; the throughput measurement in section 10 tunes them.

### 6.4 Certificates without trusting them

QUIC requires TLS 1.3, so the QUIC server must present a certificate. Beam makes it meaningless:

- R generates a self-signed certificate with `rcgen` for each punch attempt and drops it afterwards. It names nothing and is never stored.
- S builds its rustls client config with `ClientConfig::builder().dangerous().with_custom_certificate_verifier(...)`. The verifier accepts any certificate in `verify_server_cert`. It still checks the TLS handshake signature against the presented certificate with the provider's `verify_tls13_signature`, so the TLS layer is internally consistent. There is no client certificate.
- Security doesn't depend on any of this. An attacker who can intercept the path can terminate QUIC with its own certificate, but then it sees only the section 4 byte stream, which is what a TCP attacker sees today. Noise IK authenticates both static keys, encrypts the offer and the transfer key, and AEGIS protects the frames. The guarantees in section 9 of the spec hold exactly as over TCP.
- Binding the TLS session into Noise, for example with a TLS exporter in the prologue, would add nothing those guarantees need, so it is left out.

The payload is encrypted twice, once by AEGIS and once by QUIC's packet protection. The cost is one extra pass of a fast cipher on one core. Section 10 measures it.

## 7. Security and privacy

### 7.1 What each party learns

| Party | Learns | Doesn't learn |
|---|---|---|
| Discovery server | The IP address of each request and answer. Which device ID someone wants to reach, and when. The size of the Noise messages | S's identity, which message 1 encrypts. Either UDP endpoint. Any offer, file name or content |
| Anyone reading a mailbox | That someone wants to reach that device ID, and when | Who, or from where |
| STUN operator: Cloudflare, and Google only on fallback | The punch socket's public IP and port, and the time of each attempt | Who the device talks to, or that it is Beam |
| On-path observer | STUN in clear, probes with the `BEAMP2` magic, and QUIC with ALPN `beam02` visible in its Initial packets. Who connects to whom, when, and roughly how much data moves | Content |
| The peer | The other device's public endpoint and up to 2 private LAN endpoints | Nothing more than a TCP transfer reveals |

The server could link S's request IP to S's identity if S is also registered from that IP. That is the same exposure registration already has. Being listed on `/v1/peers` already exposes R's IP address to everyone.

### 7.2 Spoofed coordination

- A forged request fails Noise at R unless the forger holds a static key. A stranger with its own key can send a valid request. It is then subject to R's policy, like a stranger's TCP offer.
- Only the holder of R's static key can decrypt message 1 and learn `token`, so only R can post an answer. A mailbox reader can't block or replace it.
- A forged answer would fail Noise at S anyway.
- Probes are authenticated with the punch handshake's transport keys. A forged or reflected probe is dropped.
- A replayed message 1 is caught by R's punch replay cache, which keeps message hashes for 10 minutes with at most 4,096 entries, and by the `sent_at` check. After R restarts, a replay younger than 10 minutes makes R probe a stale endpoint for up to 8 s and nothing more: without S's ephemeral secret the replayer can't use message 2.
- An on-path attacker can send a copied probe from another address, which could make a side lock onto the wrong address. The QUIC connection or the Noise handshake then fails. That is denial of service by an on-path attacker, which section 9 of the spec already doesn't cover.

### 7.3 Amplification

- Beam never answers STUN, so a device is not a STUN reflector. The discovery server sends no UDP at all.
- The probes are the only UDP a request can make R send toward an address the requester chose. One request costs the requester one HTTP POST of about 1 KB and makes R send at most 38 probes to each of 3 candidates, about 5.4 KB over 8 s. R sends QUIC traffic only after a valid probe proves the address holds the punch keys.
- R runs at most 2 attempts at once and one per sender key every 10 s. The server allows 8 live requests per client IP. A stranger gets probes only if R accepts strangers over the internet.

### 7.4 Denial of service

- Anyone can fill a device's mailbox with 8 requests and keep it full, which blocks punching to that device. The per-IP limit means this needs several IP addresses. This is the same class of attack as registering a false address for a device's ID today.
- Each mailbox entry costs R two X25519 operations to reject. A poll returns at most 8.
- Server memory is bounded by the 10,000-record limit, about 22 MB.
- A QUIC connection held open through a long decision counts toward R's existing limit of 64 connections.

## 8. How punching fits the path order

For each send, S builds a route list from what it knows:

1. **LAN.** The peer's LAN beacon address, as today.
2. **Mapped TCP port.** The peer's server entry `ip` and `port`, from #4.
3. **Punch.** Only if S has discovery on, the peer's server entry is fresh, and the entry has `"punch": true`.
4. **Give up.**

S falls through from one route to the next only while no offer has been delivered, so a receiver can never be prompted twice for one send. Concretely, for the mapped TCP port:

- Fall through to punching if the TCP connect fails or times out (the existing 5 s `CONNECT_TIMEOUT`), or if the connection closes before any reply. These are the cases `wrong_endpoint` in `net.rs` already treats as "try the next address".
- Fall through without trying TCP if #4's reachability check says the mapped port is unreachable. #4 plans to record "whether the address was confirmed reachable"; this document calls that field `reachable` until #4 names it. That saves the 5 s timeout.
- Stop at once on any reply: accept, decline or error. That is an answer from R, and punching wouldn't change it.

Worst case before the failure message: 5 s for TCP plus 20 s for punching. The message names the step that failed, for example:

> Bob is online but can't be reached from this network. No direct connection or hole punch worked within 20 seconds. Nothing was sent.

with a second line for a known cause: "Both networks change ports per connection", "UDP is blocked on this network", "Bob's device didn't answer", or Bob's authenticated refusal.

A successful punched transfer must not save R's UDP endpoint as the contact's address, because the contact address is a TCP transfer address. `SendOutcome::Delivered` gains the path it used, and callers pass `None` to `record_authenticated_transfer` for punched transfers.

## 9. Changes for implementation

### 9.1 `docs/PROTOCOL.md`

| Section | Change |
|---|---|
| 1, Overview | A transfer runs over a TCP connection or a QUIC stream on a punched UDP path. Name the path order. |
| 3.5, Discovery server | Add the optional `punch` field to register and list. Add `Cache-Control: no-store`. If #4 puts the path order here, add step 3. |
| New 3.6, Public UDP endpoint | STUN servers, the binding request, `nat` values, timing. |
| New 3.7, Punch coordination | Prologue, `token` and `punch_id`, both payloads, refusal codes, the four HTTP endpoints, limits, expiry, polling intervals, R's checks and replay cache. |
| New 3.8, Probes | Packet format, nonces, stateless transport keys, candidates, timing, the locking rules for S and R. |
| 4, opening paragraph | "Each message or file uses one TCP connection" becomes "one connection: a TCP connection, or one bidirectional stream of a QUIC connection (section 4.11)". The diagram is unchanged. |
| 4.9, Timing | Add the punch and QUIC timeouts. The sender's rule for moving on to the next address covers routes. |
| 4.10, Failure | "Closing the TCP connection" becomes "closing the connection", with the QUIC application error code. |
| New 4.11, QUIC transport | ALPN `beam02`, one stream per transfer, certificates are not verified and why, keep-alive and idle timeout, the close sequence. |
| 5, Versioning | QUIC carries the same `BEAM02` bytes, so there is no new version. Old devices never advertise `punch` and are never asked. |
| 7, Constants | Every constant in sections 3 to 5 of this document. |
| 9, Security properties | What the server, STUN operators and observers learn. Mailbox flooding and probe amplification bounds. |
| 12, References | RFC 4787, RFC 8489, RFC 9000, RFC 9001. |
| `docs/test-vectors.json` | A punch handshake with fixed ephemerals, its `token` and `punch_id`, and one probe and one acknowledgement. |

### 9.2 `beam-proto`

- `Cargo.toml`: add quinn, rustls, rcgen and tokio, as in section 6.1.
- New `stun.rs`: request encoding, response parsing, `query(socket, servers, timeout) -> Result<StunResult, String>` returning the endpoint and the `nat` value.
- New `punch.rs`: the punch handshake on top of `auth.rs`, the payload types, probe encode and decode, and the two state machines `punch::connect(...) -> io::Result<Conn>` for S and `punch::answer(...) -> io::Result<Conn>` for R, with the constants of section 5.4 in a `PunchConfig` struct that tests can shorten.
- New `quic.rs`: the runtime, client and server endpoint setup on a given socket, the certificate and the verifier, and the blocking stream adapters.
- `auth.rs`: make the prologue a parameter of the IK functions, and let message 2 carry a payload for punching. The transfer path keeps an empty payload and length 48.
- `net.rs`: replace the concrete `TcpStream` with a `Conn` that holds a read half, a write half, the peer address and the path. TCP builds it with `try_clone`; QUIC from its stream halves. `send` takes a list of routes, where a route is a TCP address or a punch plan. `PendingOffer` and `read_offer` take a `Conn`. `SendOutcome::Delivered` gains `path`.
- `discovery_server.rs`: `register` sends `"punch": true`. `Listed` gains `punch`. New calls `post_punch`, `mailbox`, `post_answer`, `answer`, all with the same error handling as today.
- `identity.rs`: no change needed; the punch handshake uses snow with the existing secret bytes.

### 9.3 `beam-server`

- `lib.rs`: store `punch` on `Device` and return it. Add the punch record map, its limits and expiry, the four routes, the `Cache-Control` header, and the 404 for a `to` that isn't punch-capable.
- `tests/server.rs`: the tests listed in section 10.

### 9.4 `beam-cli`

- `send.rs`: build routes in path order and replace today's "Automatic port mapping isn't built yet" message with the messages in section 8.
- `receive.rs`: when `--server` is on, poll the mailbox and hand each successful `punch::answer` to the existing `handle`, which takes a `Conn`.
- `session.rs`: a `follow_mailbox` loop like `follow_server`.
- `main.rs`: a hidden `--stun <host:port>` option, repeatable, so tests can point at a local STUN server.

### 9.5 `beam-gui`

- `app.rs`, `start_send`: routes in path order, a "Connecting over the internet" status while punching, and the failure messages of section 8.
- `app.rs`, `follow_server`: poll the mailbox in the same loop, every 2 s, and run `punch::answer` on its own thread.
- `app.rs`, `handle_incoming`: take a `Conn`.

### 9.6 `beam-store`

No change. Callers pass `None` as the address after a punched transfer.

## 10. Test plan

### 10.1 Unit tests, all platforms

- STUN: parse the IPv4 sample response in RFC 5769 section 2.2, which maps to 192.0.2.1 port 32853. Reject a wrong transaction ID, a wrong cookie, a reply from another address, and an IPv6 family.
- Punch handshake: a round trip, a wrong prologue fails, a `token` that doesn't hash to `punch_id` is rejected, payloads over 512 bytes are rejected, the low-order checks apply.
- Probes: round trip, a reflected probe fails, a probe with another `punch_id` is ignored, an old nonce still decrypts.
- Test vectors for `docs/test-vectors.json`, generated with fixed ephemerals as `auth.rs` does today.

### 10.2 Server tests

In `beam-server/tests/server.rs`, against an in-process server:

- A request to an unregistered or non-punch device gets 404.
- The 9th live request to one device, and the 9th from one IP, get 429.
- An answer with a wrong token gets 404; a second answer gets 409.
- Records expire after the TTL, shortened for the test.
- Oversized bodies get 413, bad hex gets 400, every response has `Cache-Control: no-store`.

### 10.3 Loopback end to end

In `beam-proto`, with no network access: a fake STUN server thread on 127.0.0.1 that replies with the request's source address, an in-process discovery server, and two identities. Send a text and a 64 MiB file over the punch route and check the bytes. Also check that a contacts-only refusal reaches the sender within 1 s, that a silent receiver produces "didn't answer" within the shortened deadline, and that the server received less than 8 KB in total for the 64 MiB transfer.

### 10.4 Simulated NATs, on macOS

macOS has no network namespaces, and pf NAT needs root and extra interfaces, so the NAT matrix runs in process. `punch.rs` sends and receives through a small socket trait. quinn accepts any socket through `Endpoint::new_with_abstract_socket`, which takes an `Arc<dyn AsyncUdpSocket>`. A test-only virtual network implements both, with a NAT per device that has a configurable RFC 4787 mapping (endpoint-independent, address-dependent, address-and-port-dependent) and filtering behaviour of the same three kinds, plus a virtual STUN server.

Expected results:

| S's NAT | R's NAT | Expected |
|---|---|---|
| Fixed mapping, any filtering | Fixed mapping, any filtering | Success |
| Varies | Fixed mapping, address-dependent or open filtering | Success |
| Varies | Fixed mapping, address-and-port-dependent filtering | Failure within the deadline |
| Varies | Varies | Immediate failure, both `"varies"` |
| Both behind one NAT without hairpinning | | Success through `local` endpoints |

The same harness adds packet loss and reordering to check the locking rules of section 5.2, including a lost acknowledgement from R.

### 10.5 Real kernel NAT in a Linux VM

Optional, and possible on the Mac through Docker Desktop, OrbStack or colima, because the namespaces live in the Linux VM: two router containers with `iptables -t nat -A POSTROUTING -j MASQUERADE`, which behaves as a fixed mapping with address-and-port-dependent filtering, and a variant with `--random-fully` for a port-changing NAT. Each router has one Beam device behind it, and a third container runs the STUN fake and the discovery server. This catches problems the simulator models wrong. It could run in CI on Linux later.

### 10.6 Real networks, for the issue's done criteria

- Two devices on two home networks with port mapping turned off, either in the router or with #4's off switch if it has one. A transfer each way.
- One device on a phone hotspot, which often sits behind carrier NAT, to record what a hard network does.
- Throughput: the same pair and the same 1 GiB file, three runs over the mapped TCP port and three over QUIC. Record the median of each in the issue.
- The failure message appears within 20 s when one side blocks UDP.
- Code review confirms the server routes carry only the fields in section 4.4, alongside the byte count check in section 10.3.

## 11. Open questions

1. **Should this be built before port mapping has been measured?** The issue says to measure how often port mapping fails first. Recommendation: finish #4, try it on 3 to 5 real networks, and start #5 only if at least one of them can't use a mapped port. This design doesn't depend on the outcome.
2. **Should a device answer punch requests from keys that aren't saved contacts?** Recommendation: follow whatever rule #4 sets for offers that arrive from outside the LAN. If that rule is contacts only, answer strangers with `{"error":"contacts_only"}` and don't open a socket.
3. **Is `turn.cloudflare.com` acceptable as the second STUN destination?** It keeps STUN with one operator and still detects port-changing NATs. Recommendation: yes. The alternative is querying Google on every attempt, which sends every device's endpoint to a second operator.
4. **Is 20 seconds the right limit for punching?** Recommendation: yes. Together with the 5 s TCP attempt, the user waits at most 25 s for a clear answer.
5. **Should the TCP attempt and punch preparation run at the same time?** Running STUN and posting the request while the mapped port is still being tried would save up to 5 s, but would make R open a socket for transfers that end up going over TCP. Recommendation: sequential for the first version, and skip TCP when #4 marks the port unreachable.
6. **Should punching try when one side's NAT changes ports per destination?** Recommendation: yes. It costs at most 20 s and works when the other side filters by address only. Give up at once only when both sides report `"varies"`.
7. **Polling every 2 seconds, or long polling?** Long polling would cut 1 to 2 s from each attempt but holds a server worker thread per waiting device. Recommendation: poll every 2 s now, matching the app's existing `/v1/peers` interval, and revisit if the server moves off tiny_http's fixed thread pool.
8. **Should the mailbox poll fold into `GET /v1/peers`?** It would halve the app's request rate. Recommendation: keep a separate endpoint, because #4 is changing `/v1/peers` now and `beam receive` doesn't poll `/v1/peers` at all.
9. **IPv6?** Two devices with global IPv6 addresses often need no NAT traversal, only a firewall opening. Recommendation: IPv4 only for now, matching discovery, and track IPv6 in its own issue.
10. **Is the extra QUIC encryption layer acceptable?** Recommendation: yes, if the throughput measurement shows QUIC within 20% of TCP on the same link. If it doesn't, tune the windows first, and look at quinn's BBR congestion controller second.
