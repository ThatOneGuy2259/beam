# Beam protocol, version 2

This document specifies the Beam protocol as the reference implementation in this repository speaks it today. A second implementation written from this document alone should interoperate with the reference implementation.

Version 2 ("BEAM02") adds peer authentication (issue #2). Every device has a static key pair, every transfer starts with a Noise handshake that proves both devices' keys, and the offer travels encrypted. Version 2 does not interoperate with version 1: a version 2 device rejects version 1 connections and ignores version 1 beacons. Section 9 summarises the changes. Section 7 adds optional six-digit pairing. Section 4.12 adds relayed room files, which members of a group room pass on to each other.

## 1. Overview

Beam sends text messages and files between devices, on one local network or, with the optional discovery server, across networks. It has two parts:

- **Discovery.** Each device announces itself on the LAN with a UDP beacon that carries its static public key, and can also list itself on a discovery server. Section 3.
- **Transfer.** The sender opens one connection per message or file: a TCP connection, or a QUIC stream on a punched UDP path (sections 3.7 to 3.9) when no TCP address works. It runs a Noise IK handshake to the key it expects the receiver to have, with the offer encrypted inside the first message. The receiving user accepts or declines. On accept, the receiver completes the handshake, the sender hands over a fresh transfer key and streams the payload as encrypted frames, and the receiver answers with an authenticated acknowledgement. Section 4.

Transfers go directly between devices. An optional discovery server, section 3.5, helps devices on different networks find each other and relays the small encrypted messages that set up a punched path, but no transfer data passes through it. A device is both a sender and a receiver.

A sender tries these paths in order, and gives up when all fail. Pairing (section 7) uses the same order.

1. The last address that worked with the receiver, when it is a saved contact.
2. The receiver's current address: its LAN address when a beacon from it is less than 5 seconds old, otherwise its address on the discovery server (a port its router forwards, section 3.6).
3. A punched UDP path, when the receiver is on the discovery server's list.

Section 4.9 gives the rule for moving from one path to the next.

## 2. Conventions

The words MUST, MUST NOT, SHOULD and MAY have the meanings given in RFC 2119.

- All multi-byte integers are unsigned and little-endian, except where a section says otherwise.
- `u16`, `u32` and `u64` are integers of 2, 4 and 8 bytes.
- `a || b` is the concatenation of byte strings `a` and `b`.
- Byte values are written in hexadecimal, for example `0x01`.
- 1 KiB is 1,024 bytes and 1 MiB is 1,048,576 bytes.
- JSON text is UTF-8 without a byte order mark.
- `hex(x)` is the lowercase hexadecimal encoding of `x`, two characters per byte.

"Reference implementation" means the Rust code in the `beam-proto` crate: `identity.rs`, `auth.rs`, `discovery.rs`, `discovery_server.rs`, `port_mapping.rs`, `net.rs`, `relay.rs`, `pairing.rs`, `crypto.rs`, `stun.rs`, `punch.rs` and `quic.rs` in `crates/beam-proto/src/`. "Reference server" means the `beam-server` crate.

## 3. Identity and discovery

### 3.1 Device identity

Each device has one static X25519 key pair (RFC 7748), generated once and kept for as long as the device keeps its profile.

- A **public key** MUST NOT be a low-order point. A device MUST reject a public key whose X25519 product with any clamped scalar is all zero bytes; this covers the small-order points and their non-canonical encodings. `low_order_keys` in `docs/test-vectors.json` lists seven such encodings.
- The **ID** is `hex(BLAKE3(public key)[0..16])`: 32 lowercase hexadecimal characters. It is derived from the key, so a beacon or offer whose ID doesn't match its key is invalid.
- The **safety number** of two devices is computed from their public keys `a` and `b`, ordered so that `a` is the lexicographically smaller of the two 32-byte strings:

  ```
  digest = BLAKE3("beam v2 fingerprint" || a || b)
  n      = first 8 bytes of digest as a big-endian u64, modulo 10^16
  ```

  It is shown as 16 decimal digits with leading zeros, in four groups of four separated by spaces, for example `0042 1337 0000 9999`. Both devices compute the same number. Users compare it to check that each device holds the key the other expects.

### 3.2 Beacon format

Discovery is IPv4 only. It uses UDP port 47999. A beacon is one UDP datagram that holds one JSON object:

```json
{"app":"beam","v":2,"id":"b62d0dc0ab0c851a6e34e79d1f3f15d3","name":"Bob","port":50000,"static_pub":"de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"}
```

| Field | Type | Meaning |
|---|---|---|
| `app` | string | MUST be `"beam"` |
| `v` | integer | MUST be `2` |
| `id` | string | The device's ID, section 3.1 |
| `name` | string | Display name, at most 128 bytes of UTF-8. It can change at any time |
| `port` | integer, 1 to 65535 | The TCP port on which the device accepts transfers |
| `static_pub` | string | `hex` of the device's 32-byte static public key: exactly 64 lowercase hexadecimal characters |

All six fields are required. A receiver MUST ignore fields it does not know. A beacon MUST NOT exceed 1,200 bytes. A sender that has a longer name MUST shorten it on a character boundary.

### 3.3 Sending beacons

A device SHOULD send its beacon once per second to each of these destinations, all on UDP port 47999:

1. The multicast group 239.255.42.99, on the loopback interface and on every IPv4 interface that has a broadcast address, with a TTL of 1. The reference implementation skips interfaces without one, such as VPN tunnels.
2. The broadcast address of every IPv4 interface that has one.
3. The IPv4 address of every peer it has recorded (section 3.4), every saved contact, and every address the user entered by hand.

Every tenth second, a device SHOULD also send its beacon to every host address of each subnet it is attached to, if the subnet's prefix is /22 or longer. The sweep skips the device's own address, the network address and the broadcast address. The sweep exists because many Wi-Fi networks drop multicast and broadcast traffic between clients.

### 3.4 Receiving beacons

A device listens on UDP port 47999 and joins the multicast group on the interfaces of section 3.3. The reference implementation joins once, when it starts. It SHOULD use a receive buffer larger than 1,200 bytes so that an oversized datagram is recognised rather than truncated. For each datagram it ignores the datagram if any of these is true:

1. It is longer than 1,200 bytes, or is not a JSON object with the fields of section 3.2.
2. `app` is not `"beam"`, or `v` is not `2`.
3. `port` is 0, or `name` is longer than 128 bytes.
4. `static_pub` is not 64 lowercase hexadecimal characters, or is a low-order point.
5. `id` is not the ID of `static_pub`.
6. `id` is the device's own ID.

Otherwise it records the peer: its ID, name, key, and a transfer address made of the datagram's source IP address and the beacon's `port`. A device SHOULD bound how many peers it records, and SHOULD prefer keeping recently heard peers over recording new ones. The reference implementation keeps at most 256.

The reference implementation also records the sender of an authenticated offer (section 4.2) that arrived over TCP, at the connection's source IP address and the offer's `port`, when that port is not 0. That sender then counts as online and gets beacons by unicast, even if its own beacons don't reach the device.

When a beacon adds a peer ID that the device's peer table doesn't hold, it SHOULD send its own beacon to the datagram's source IP address on port 47999 at once. This lets two devices find each other when traffic gets through in only one direction.

A peer counts as online while its last beacon, or its last authenticated offer, is less than 5 seconds old.

**A beacon is a hint.** Anyone can copy a valid beacon and change its address. A device MUST NOT let a beacon change anything it trusts, such as a saved contact's key, name or address. The key in a beacon is only confirmed when a handshake with it succeeds (section 4).

### 3.5 Discovery server

A discovery server lets devices on different networks find each other. It is optional. Devices on the same network find each other with beacons alone. The server only records where devices are. No transfer data passes through it.

The server speaks HTTP/1.1. Request and response bodies are JSON. Every error response the server's routes produce has a status code of 400 or above and the body `{"error": "<reason>"}`, and every such response carries `Cache-Control: no-store`, so that a proxy in front of the server never caches a list or a mailbox. The reference server's HTTP library answers some malformed requests itself, before any route runs, without that body or header: 400 for a bad request line or header, 408 for a timeout, 417 for a failed `Expect`, and 505 for an HTTP version above 1.1. The reference server closes a connection when one read from it or one write to it waits more than 10 seconds. It answers 408 first if no request had started, and 400 if a body stopped arriving. Any route answers 400 when it can't read the body or tell the client's address, and 413 when the body is larger than 4,096 bytes. A known path with the wrong method gets 405, and an unknown path 404.

**Register.** `POST /v1/register` with the body:

```json
{"id":"b62d0dc0ab0c851a6e34e79d1f3f15d3","static_pub":"de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f","name":"Bob","port":50000}
```

| Field | Rule |
|---|---|
| `id` | The ID of `static_pub`, section 3.1 |
| `static_pub` | `hex` of the device's static public key: exactly 64 lowercase hexadecimal characters, not a low-order point |
| `name` | 1 to 128 bytes of UTF-8, not only white space, with no control characters. A device with a longer name MUST shorten it on a character boundary |
| `port` | 1 to 65535. The port on the device's public address that reaches its TCP transfer port: the router's forwarded port when the device has one (section 3.6), otherwise the transfer port itself |
| `punch` | Optional boolean. `true` means the device reads its mailbox and answers punch requests (section 3.8). Absent means `false` |

The first four fields are required. The server records the device with the public IP address the request came from, and answers:

```json
{"ip":"198.51.100.4","ttl_secs":60}
```

`ip` is the address the server recorded, which lets a device learn its own public address. Transfers and hole punching are IPv4 only, so a client SHOULD connect to the server over IPv4. Otherwise a dual-stack device can be listed under an IPv6 address that no peer can reach. The reference implementation connects over IPv4 only. A registration lasts `ttl_secs` seconds. A device that wants to stay listed SHOULD register again every 20 seconds. The reference implementation also registers again at once when its forwarded port changes. A new registration for an `id` replaces the old one.

| Status | Meaning |
|---|---|
| 200 | Registered |
| 400 | The body is not valid JSON or breaks a rule above |
| 413 | The body is larger than 4,096 bytes |
| 429 | Other devices registered from this client's IP address already reach the server's limit, 32 in the reference server. A device already registered from that address can register again |
| 503 | The server holds its maximum number of devices, 10,000 in the reference server |

**List.** `GET /v1/peers` returns every device whose registration has not expired:

```json
{"peers":[{"id":"b62d0dc0ab0c851a6e34e79d1f3f15d3","static_pub":"de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f","name":"Bob","ip":"198.51.100.4","port":50000,"age_secs":12}]}
```

`age_secs` is the time since the device last registered. The peer's transfer address is `ip` combined with `port`.

**Using the list.** The reference implementation fetches the list every 2 seconds. A client MUST apply rules 3 to 6 of section 3.4 to each entry and ignore entries that fail them. A client SHOULD also ignore an entry whose `age_secs` is over 30 seconds, the re-registration interval plus 10 seconds. That device has missed a re-registration and has most likely left, though the server keeps it listed until its registration expires. Without this rule a device that left shows online, and a sender tries to punch through to it, for up to 60 seconds. An entry is a hint, exactly like a beacon, and the rules in the last paragraph of section 3.4 apply to it. A device heard on the LAN SHOULD keep its LAN address. A device on the server's list counts as online while the list it came from is less than 5 seconds old.

**Public address.** When the server runs behind a Cloudflare tunnel, every request arrives from the tunnel process on the same machine. The server then takes the address from the `CF-Connecting-IP` header. It MUST honour that header only on connections from a loopback address, and use the connection's source address in every other case.

**Security.** Registrations are not signed. The server checks that `id` belongs to `static_pub`, but any client can register any device's `id` and `static_pub` with its own address. That can stop transfers from reaching the device, but cannot impersonate it: the handshake in section 4 fails without the device's secret key. As with beacons, a device that is not yet a saved contact is trusted on first use, so a false entry under a familiar name can pass as a new device until the users compare safety numbers. Any client can read the whole list, including every device's name, key and public IP address. A listed address being reachable is not guaranteed: a router or firewall in front of the device can still block the transfer connection.

### 3.6 Port mapping

A device behind a home router can ask the router to forward a public port to its transfer port, so that devices on other networks can connect. A device that registers with a discovery server SHOULD try this, and SHOULD stop forwarding when it stops registering.

A device tries NAT-PMP (RFC 6886) first, by asking the gateway of its default route on UDP port 5351 for a TCP mapping. If that gets no answer or an error, it tries UPnP IGD: it finds the gateway with SSDP and calls `AddPortMapping`, falling back to `AddAnyPortMapping` when that fails. It asks for the same external port as its transfer port and accepts whatever port the router grants. The reference implementation finds the default gateway with the macOS command `route -n get default`, so on Linux and Windows it skips NAT-PMP and goes straight to UPnP. It doesn't use a router that offers only permanent UPnP mappings.

The device asks for a lease of 600 seconds and renews it at half that, whatever lease the router grants, and removes it when it stops. After a failure it tries again every 60 seconds.

The device registers the router's external port as `port` (section 3.5). When the router's external address differs from the `ip` the server answered with, the device is behind a second NAT run by its provider (carrier-grade NAT). The mapping then can't be reached from outside, and the device SHOULD tell its user.

### 3.7 Public UDP endpoint

Hole punching needs each device's public UDP endpoint: the address and port its NAT shows to the internet for one UDP socket. A device learns it with STUN binding requests (RFC 8489) sent from that socket. The discovery server can't do this, because it may sit behind an HTTP-only tunnel.

A request is 20 bytes: type `0x0001`, length 0, magic cookie `0x2112A442` (big-endian, like all STUN fields) and a random 12-byte transaction ID. It carries no attributes. A client accepts a response only if its type is `0x0101`, its cookie and transaction ID match, and it comes from the address the request went to. It reads `XOR-MAPPED-ADDRESS` (`0x0020`), or `MAPPED-ADDRESS` (`0x0001`) if that is absent, and accepts only the IPv4 family.

The reference implementation asks `stun.cloudflare.com:3478` and `turn.cloudflare.com:3478` together, sending again at 500 ms and 1,500 ms and waiting at most 2,500 ms. Only if neither answers does it ask `stun.l.google.com:19302` on the same schedule. Comparing the two Cloudflare answers gives the NAT's behaviour, `nat`:

| `nat` | Meaning |
|---|---|
| `"fixed"` | Both servers saw the same endpoint |
| `"varies"` | They saw different endpoints: the NAT picks a port per destination, so the endpoint STUN saw may not be the one a peer must use |
| `"unknown"` | Only one server answered |

Each attempt uses a new socket, bound to every interface on a port the system picks, and queries STUN once. STUN, probes and QUIC all use that socket.

### 3.8 Punch coordination

The two devices swap endpoints through the discovery server. They do it inside a Noise handshake, so the server relays only ciphertext, only the receiver can read the sender's endpoint, and both end up with keys for the probes. The device that wants to connect, a sender or a pairing initiator (section 7), is called S. The other device is R.

**Handshake.** The pattern is `Noise_IK_25519_ChaChaPoly_BLAKE2s`, as in section 4.1, initiated by S to R's static key, with the prologue `"BEAM02-punch" || punch_id`. S makes a random 16-byte `token` per attempt, and `punch_id` is the first 16 bytes of BLAKE3(`token`). The same low-order checks as section 4.1 apply. Message 1 (`e, es, s, ss`) is 96 bytes plus the length of its payload: the ephemeral key (32), the encrypted static key (32 + 16) and the payload's tag (16). Message 2 (`e, ee, se`) is 48 bytes plus the length of its payload: the ephemeral key (32) and the payload's tag (16). No magic or length prefix is added: the server carries each message as hex.

Message 1's payload is a JSON object of at most 512 bytes:

```json
{"token":"6b1f0c2a9e4d4b7f8a3c5e7d9f1b2c4d","udp":"203.0.113.7:61234","local":["192.168.1.20:61234"],"nat":"fixed","sent_at":1765200000}
```

| Field | Rule |
|---|---|
| `token` | `hex` of the token. R MUST check that it hashes to the `punch_id` in the prologue |
| `udp` | S's public endpoint, section 3.7 |
| `local` | Up to 2 endpoints of S's socket on its own IPv4 interface addresses, for two devices behind one public address. May be empty. The reference implementation takes the first two addresses that aren't loopback or link-local, so a VPN or public interface address can take a place, and R uses only the first two it receives |
| `nat` | Section 3.7 |
| `sent_at` | Unix time in seconds on S's clock |

Message 2's payload, also at most 512 bytes, is either R's endpoints, `{"udp":"198.51.100.4:50122","local":[],"nat":"fixed"}`, or a refusal, `{"error":"<code>"}`. The codes are `"contacts_only"` (R accepts only saved contacts), `"busy"` (R runs too many attempts) and `"no_udp"` (R's STUN failed). A refusal is authenticated, because it is inside message 2.

**Server routes.** Each `msg` is lowercase `hex` of one Noise message, at most 1,024 bytes before encoding. The general statuses of section 3.5 apply too: 400 for a malformed ID, `punch_id`, token or `msg`, and 413 for a body over 4,096 bytes.

| Request | Body or path | Answer |
|---|---|---|
| `POST /v1/punch` | `{"punch_id","to","msg"}`: the request ID, R's device ID, message 1 | `200 {"ttl_secs":30}`. `404` if `to` isn't registered with `"punch": true`, `409` if `punch_id` is in use, `429` if `to` or this client's IP address already has 8 live requests, `503` at 10,000 live requests |
| `GET /v1/punch/for/<id>` | | `{"requests":[{"punch_id","msg","age_ms"}]}`: the unanswered live requests for that device, oldest first |
| `POST /v1/punch/answer` | `{"token","msg"}`: the token from message 1, and message 2 | `200 {}`. The server finds the request whose `punch_id` is BLAKE3(`token`)'s first 16 bytes. `404` if there is none, `409` if it already has an answer |
| `GET /v1/punch/<punch_id>` | | `{"answer":"<hex>"}`, or `{"answer":null}` before R answers. `404` once the request has expired |

A request and its answer expire 30 seconds after the request was posted. Only R can answer, because only R can decrypt `token`.

**Polling.** A device registered with `"punch": true` SHOULD read its mailbox every 2 seconds. S reads the answer every 500 ms for up to 8 seconds.

**Receiver checks.** For each new request R:

1. Reads message 1 and drops the request silently if its length is outside 96 to 608 bytes, Noise fails, S's static key is R's own, the payload isn't valid JSON, `token` isn't 16 bytes or doesn't hash to `punch_id`, `sent_at` is more than 600 seconds from R's clock, or the hash of message 1 was seen in the last 600 seconds. The reference implementation remembers at most 4,096 hashes, and while that memory is full it drops every new request.
2. Applies its policy to S's authenticated static key. A device that accepts only saved contacts refuses others with `"contacts_only"`, except while it shows a pairing code (section 7.1). R SHOULD run at most 2 attempts at once and at most one per sender key at a time, refusing others with `"busy"`. A sender's next attempt can start as soon as its previous one ends, so a second message sent right after the first gets its own path.
3. Opens a socket, runs STUN, and answers with its endpoints, or with `"no_udp"`.

S gives up at once if both sides' `nat` is `"varies"`.

### 3.9 Probes

After the swap, both devices send probes from their punch sockets. A probe is 47 bytes:

| Bytes | Content |
|---|---|
| 6 | `BEAMP2` |
| 16 | `punch_id` |
| 8 | `u64` nonce. Each side counts from 0 and never repeats one |
| 17 | The type byte encrypted with the punch handshake's transport key for this direction, under that nonce, and its 16-byte tag |

Type `0x01` is a probe and `0x02` an acknowledgement. The nonce is explicit so that lost and reordered datagrams still decrypt. A packet that fails any check is ignored.

Each side probes every candidate address of the other: its `udp` endpoint, preceded by its `local` endpoints when both sides have the same public IP address. It sends every 100 ms for the first second and every 250 ms after that, and answers every valid probe with an acknowledgement to the probe's source address, which also becomes a candidate.

- S settles on the source address of the first valid packet from R, of either type. It stops probing and starts QUIC (section 4.11) to that address on the same socket. S probes for at most 6 seconds.
- R settles on the source address of an acknowledgement, or of a packet that isn't a valid probe from an address that has already sent one. The second case is S's first QUIC packet when R's acknowledgement was lost; R drops it and S sends it again. R then accepts one QUIC connection on the socket, only from that address. R probes for at most 8 seconds.

S aims to finish its whole attempt, from STUN to an open QUIC stream, within 20 seconds. The reference implementation checks that limit between steps, so a slow STUN round or HTTP request can carry it past 20 seconds: each HTTP request has its own 10-second limit, and the QUIC handshake gets at least 1 second. Each side gives the QUIC handshake at most 5 seconds.

## 4. Transfer

Each message or file uses one connection: a TCP connection, or one stream of a QUIC connection on a punched path (section 4.11). The bytes are the same on both. The sender connects to an address of the receiver and must already know the static public key it expects the receiver to have: from a saved contact, or from a beacon (section 6). The exchange:

```
Sender                                                Receiver
  | 1. "BEAM02", length, Noise message 1 (offer)         |
  |----------------------------------------------------->|  authenticates the sender
  |                                                      |  the user accepts or declines
  | 2. reply: 0x00 | 0x02 error | 0x01 Noise message 2   |
  |<-----------------------------------------------------|
  | 3. transfer key record, then frames 0 .. n-1          |
  |----------------------------------------------------->|
  | 4. acknowledgement record                            |
  |<-----------------------------------------------------|
```

### 4.1 Handshake

The handshake is Noise (revision 34) with the protocol name `Noise_IK_25519_ChaChaPoly_BLAKE2s` and the 6-byte prologue `BEAM02` (`0x42 0x45 0x41 0x4D 0x30 0x32`).

- The sender is the initiator. Its static key is its device key. It supplies the receiver's expected static public key as the `IK` pre-message.
- The receiver is the responder. Its static key is its device key.
- Both sides MUST use fresh Noise state, including a fresh ephemeral key, for every connection.

Noise's X25519 does not reject low-order points. A Beam implementation MUST:

- reject message 1 if its ephemeral key (its first 32 bytes) is a low-order point, before processing it;
- reject message 1 if the sender's static key, once decrypted, is a low-order point, before acting on the offer;
- reject message 2 if its ephemeral key (its first 32 bytes) is a low-order point, before processing it.

### 4.2 Message 1 and the offer

The sender sends:

| Bytes | Content |
|---|---|
| 6 | Magic: the ASCII characters `BEAM02` |
| 2 | `u16` length of the Noise message, 97 to 4,192 |
| length | Noise message 1 (`e, es, s, ss`): the ephemeral key (32), the encrypted static key (32 + 16), and the encrypted offer (offer length + 16) |

The offer is a JSON object of 1 to 4,096 bytes, the payload of message 1. A receiver MUST check the magic and the length before it allocates anything for the message, and MUST close the connection without replying if either is wrong or if the Noise message fails to authenticate.

The offer has these fields. All are required except `room` and `relay`:

| Field | Type | Meaning |
|---|---|---|
| `from_id` | string | The sender's ID. MUST equal the ID of the sender's authenticated static key |
| `from_name` | string | The sender's display name, at most 128 bytes of UTF-8 |
| `kind` | string or object | What is offered. See below |
| `size` | integer, 0 to 2^64 - 1 | Length of the payload in bytes, before compression and encryption |
| `port` | integer, 0 to 65535 | The sender's own transfer port, so that the receiver can reach it later. 0 means none |
| `room` | object | The group room the payload belongs to. Absent means a 1:1 message. See "Rooms" below |
| `relay` | object | Makes the offer a relayed room file (section 4.12). Only with `room` and a `File` kind |

`kind` is one of:

- The string `"Text"`. The payload is a text message in UTF-8. `size` MUST NOT exceed 16 MiB.
- The object `{"File":{"name":"report.pdf"}}`. The payload is the content of a file with that name, at most 255 bytes of UTF-8.
- The object `{"Chunks":{"file":"<32 hex characters>"}}`. A chunk request (section 4.12.5): no payload, so `size` MUST be 0, and `room` is required.

A receiver MUST ignore fields it does not know and MUST reject an offer that repeats a field this section defines. `size` can exceed 2^53, so a JSON parser that stores numbers as 64-bit floats will not read large values exactly.

Example:

```json
{"from_id":"c120c662fd009e925d9934ed0ab882ab","from_name":"Alice","kind":"Text","size":12,"port":50000}
```

#### Rooms

A group room is a set of devices that share one conversation. A sender delivers a room message by making one ordinary transfer to each member, each with the same `room` field. Nothing else about the transfer changes.

```json
"room":{"id":"5a1e0f3c9b7d42e6a8c4f0b2d6e8a1c3","name":"Design team","members":["c120c662fd009e925d9934ed0ab882ab","b62d0dc0ab0c851a6e34e79d1f3f15d3"]}
```

| Field | Type | Meaning |
|---|---|---|
| `id` | string | Names the room. Exactly 32 lowercase hex characters: 16 random bytes, chosen by whoever creates the room. Knowing it grants nothing |
| `name` | string | The room's display name. 1 to 64 bytes of UTF-8, not only white space, with no control characters (Unicode category Cc) |
| `members` | array of strings | The IDs (section 3.1) of the sender's current member list, including the sender. At most 32 |

Members are listed by ID only. A receiver learns a member's name and key the way it learns any device's: from its contacts, a beacon or the discovery server. Because an ID is derived from a key, a key found there can be checked against the ID before the receiver sends anything to that member.

Rules:

- A sender MUST NOT send a `room` that breaks a limit above. `members` MUST contain the sender's `from_id`, and no ID MAY appear in it twice.
- A room that breaks a rule makes the offer invalid. The receiver refuses it with error code 2 (rule 3 below) and does not ask its user. The reference implementation's reason starts with `bad room in offer:`.
- A receiver that supports rooms files the payload under the room with that `id`, not under the 1:1 conversation with the sender. It SHOULD use `members` to learn who else is in the room.
- A receiver that doesn't support rooms ignores the field, as it ignores every unknown field, and treats the payload as a 1:1 message from the sender. Rooms need no new protocol version.
- The reference implementation merges `members` into its own list by union: it adds IDs it didn't know (up to 32 members in all) and removes none. Removing a member is local to the device that does it, and a later offer that lists the member adds them back.
- This version has no leave message. A device that leaves a room deletes it and declines every later offer for that room's `id`. The other members don't learn of it and keep sending to it until a later version adds a leave notice.

The limits keep the largest possible offer, with a room and with every other field at its limit, within the 4,096-byte offer limit.

Rules for the receiver, in this order, before it shows the offer to its user:

1. If the sender's static key is the receiver's own, close the connection.
2. If it has already accepted the same message 1 bytes recently, close the connection (section 4.9).
3. If the offer is not valid JSON, breaks a rule above, or its `from_id` doesn't match the sender's key, reply with error code 2 (section 4.3).
4. Apply its own policy (section 6), which can reply with error code 1.

The sender's name and the file name are still claims of the sender, now authenticated as coming from the holder of its key. The file name is untrusted: the receiver MUST use only its final path component and MUST NOT let the name select a directory. The reference implementation substitutes `file` when the result is empty or `..`.

### 4.3 Reply

The receiver answers with one of three replies. It MAY take as long as its user needs to decide.

| First byte | Meaning | Following bytes |
|---|---|---|
| `0x00` | Declined | None. The receiver closes the connection |
| `0x02` | Cannot accept | `u16` error code, `u16` reason length (at most 256), then that many bytes of UTF-8 for the sending user. The receiver closes the connection |
| `0x01` | Accepted | `u16` length, which MUST be 48, then Noise message 2 (`e, ee, se`): the receiver's ephemeral key (32) and the tag of an empty payload (16) |

Error codes:

| Code | Meaning |
|---|---|
| 1 | The receiver only accepts known contacts, and the sender isn't one |
| 2 | The offer is invalid |
| 3 | The receiver could not prepare to store the payload |
| 4 | The receiver is busy or not receiving |
| 5 | The receiver doesn't hold the relayed file a chunk request asked for, or not for the requester (section 4.12.5) |

A sender MUST treat any other code as "cannot accept" and any other first byte as an error. It MUST reject a reason longer than 256 bytes, and SHOULD replace control characters before showing a reason.

**Declines and errors are not authenticated.** Only message 2 proves the receiver holds the expected key, and a decline or error comes before it. Anyone who can interfere with the connection can forge one. A sender SHOULD say so when it shows them, and MUST NOT treat them as proof of anything about the receiver.

The sender MUST authenticate message 2 before it sends anything else. A missing or invalid message 2 is a failed connection.

The receiver SHOULD make sure it can store the payload before it accepts. The reference implementation creates the destination file exclusively first and sends error code 3 if that fails.

### 4.4 Transport records

After message 2, both sides split the Noise state into two transport cipher states, one per direction, each with a nonce counter that starts at 0. A transport record is:

| Bytes | Content |
|---|---|
| 2 | `u16` length of the Noise transport message |
| length | The Noise transport message: the encrypted plaintext and a 16-byte tag |

A transfer sends exactly one record in each direction. A relayed room file and a chunk request send more (section 4.12). A side MUST reject a record whose length is not the one given below, and one that fails to authenticate. A record's plaintext is at most 65,519 bytes.

### 4.5 Transfer key

Immediately after it has authenticated message 2, the sender generates a fresh random 16-byte transfer key and sends it as a transport record (length 32: the key and a tag). It then sends the frames (section 4.6) at once, in the same flight.

The receiver MUST authenticate the key record before it reads any frame. A transfer key MUST NOT be used for more than one transfer.

### 4.6 Frames

The sender splits the payload into chunks of 4 MiB (4,194,304 bytes). Only the last chunk can be shorter. A payload of `size` bytes has `n = ceil(size / 4 MiB)` chunks, numbered from 0. A payload of 0 bytes has no chunks.

Each chunk travels as one frame:

| Bytes | Content |
|---|---|
| 8 | `index`: `u64` chunk number |
| 4 | `plain_len`: `u32` length of the chunk before compression |
| 4 | `body`: `u32`. Bits 0 to 30 are `body_len`, the number of bytes that follow this header. Bit 31 is the LZ4 flag |
| `body_len` - 16 | Ciphertext |
| 16 | Authentication tag |

The first 16 bytes are the frame header.

**Compression.** For each chunk the sender chooses one of two forms:

- Raw. The LZ4 flag is 0 and the data to encrypt is the chunk itself.
- Compressed. The LZ4 flag is 1 and the data to encrypt is the chunk compressed as one LZ4 block. The block has no frame header, no length prefix and no dictionary. Each chunk is compressed on its own.

The sender MAY choose either form for any chunk. The reference implementation compresses a chunk only when the compressed length is less than `plain_len - floor(plain_len / 32)`, a saving of a little over 3%.

**Encryption.** The cipher is AEGIS-128L (RFC 10032) with a 128-bit key, a 128-bit nonce and a 128-bit tag.

- Key: the transfer key (section 4.5).
- Nonce: `index` as a `u64`, followed by 8 zero bytes.
- Associated data: the 16 bytes of the frame header.
- Plaintext: the raw or compressed chunk.

The ciphertext has the same length as the data that was encrypted, so `body_len` is that length plus 16.

**Limits.** In every frame:

- `plain_len` MUST NOT exceed 16 MiB (16,777,216).
- `body_len` MUST be at least 16 and MUST NOT exceed 16,843,073, which is 16 MiB + floor(16 MiB / 255) + 64.
- If the LZ4 flag is 0, `body_len - 16` MUST equal `plain_len`.
- If the LZ4 flag is 1, the decompressed data MUST be exactly `plain_len` bytes long.

### 4.7 Frame stream

The sender writes frames 0 to `n - 1` in order, with nothing between them.

The receiver reads exactly `n` frames. It MUST abort the transfer if any of the following is true:

- A frame's `index` is not the next expected number.
- A frame breaks a limit in section 4.6.
- The tag does not verify.
- Decompression fails.
- The total chunk length received so far exceeds `size`.
- After `n` frames, the total chunk length does not equal `size`.

The receiver MUST verify a frame's tag before it uses the frame's content. It MUST NOT show or keep a partial payload after an abort. The reference implementation deletes the partial file.

### 4.8 Acknowledgement

When the receiver has verified and stored every chunk, it sends a transport record of length 17 whose plaintext is one status byte:

| Status | Meaning |
|---|---|
| `0x01` | Delivered: every chunk was verified and stored |
| `0x02` | Failed: the receiver could not verify or store the payload. Best effort: the receiver may also just close the connection |

The sender MUST treat the transfer as delivered only on an authenticated `0x01`. A `0x02`, an unknown status, a record that fails to authenticate, invalid framing, or a connection that closes first are all failures. Both sides then close the connection.

### 4.9 Replay, limits and timing

- A receiver SHOULD remember the hashes of message 1 bytes it has authenticated for the length of its decision window, and close a connection that repeats one without replying. A replay that arrives later can raise a prompt but cannot complete message 2 and the key handoff, which need the original sender's ephemeral secret.
- A receiver SHOULD bound the offers waiting for a decision, replying with error code 4 when it is full. It SHOULD also bound the connections it handles at once. The reference implementation closes a connection over that bound, 64, without reading or replying.

Timing in the reference implementation, which other implementations MAY copy:

- The receiver closes the connection if a read of message 1 waits 10 seconds for data. The limit applies to each read, not to message 1 as a whole.
- The receiver sends `0x00` if its user has not answered within 120 seconds.
- The receiver closes the connection if a read of the key record waits 10 seconds for data after message 2, again per read.
- The sender waits up to 130 seconds for a reply.
- Over TCP, after the reply on the sender and after the key record on the receiver, either side fails the transfer if a read or write waits 60 seconds without progress. The receiver deletes the partial file. Over QUIC, the idle timeout in section 4.11 does this instead.
- A sender connecting to a saved contact tries the contact's last authenticated address first, then the device's current address (section 1) if it has the same key. It moves on to the next address only if a connection can't be made, closes before any reply, or gets no reply within the 130 seconds above. The same rule decides when to try a punched path, after every address, so a receiver is never asked twice for one transfer.

### 4.10 Failure

There is no error message after the reply other than the failed acknowledgement. Either side aborts a transfer by closing the connection, and the other side treats a closed connection as a failure.

### 4.11 QUIC transport

On a punched path a transfer, or a pairing run (section 7), goes over QUIC (RFC 9000) on the punch socket. S is the QUIC client and R the server.

- The ALPN is `beam02`. S opens one bidirectional stream and writes exactly the bytes it would write on a TCP connection: section 4 for a transfer, section 7.2 for pairing. R tells the two apart by the magic, as on TCP.
- R presents a self-signed certificate made for the attempt, and S accepts any certificate. Noise inside the stream authenticates both devices and encrypts everything, exactly as over TCP, so QUIC's TLS adds no trust. Section 10 holds unchanged.
- Each side sends a keep-alive every 5 seconds, which holds the NATs open while R's user decides, and closes the connection after 30 seconds without traffic.
- When R is done with the stream, after the acknowledgement, after pairing record 4, or after a failure, it finishes its side of the stream and waits up to 2 seconds for S to close the connection, so its last bytes are not lost when R closes.
- The address of a punched path belongs to the other device's NAT. Neither side saves it as a contact's address, after a transfer or after pairing. There is no way to resume a transfer. The sender starts again with a new connection, new Noise state and a new transfer key.

### 4.12 Relayed room files

A room file sent as in sections 4.1 to 4.8 leaves the sender once per member. A relayed room file leaves it about once: the members pass its chunks to each other. Rooms are described in section 4.2.

Roles:

- The **origin** is the member who sends the file. It encrypts the file once.
- A **giver** is a member that hands the file to another member: the origin, or any member that holds the file.
- A **holder** is a member that has some or all of the file's frames and serves them to other members of the room.

#### 4.12.1 The file

The origin chooses a random 16-byte file ID and a random 16-byte file key. It splits the file into `n` chunks as in section 4.6 and seals each chunk once, as frame `index`, exactly as section 4.6 describes, with the file key in place of the transfer key.

- The origin MUST seal each chunk once, and MUST NOT seal anything else under the file key. Every member stores and forwards the frames it received, byte for byte, and never seals again. So each nonce (the chunk index) is used once under the file key, as section 4.6 needs. Sending the same file again means a new file ID and a new file key.
- `n` MUST NOT exceed 500,000 (about 1.9 TiB), so that a bitmap of the chunks fits in one record.

The **hash** of a frame is BLAKE3 of the whole frame: its 16-byte header, ciphertext and tag. The **manifest root** commits to the file:

```
root = BLAKE3-derive-key("BEAM02 relay manifest",
         file_id || room_id || u32(len(name)) || name || u64(size) || hash_0 || ... || hash_{n-1})
```

`room_id` is the room's `id` as its 32 ASCII characters, `name` the file name in UTF-8, and BLAKE3-derive-key BLAKE3's key derivation mode with that context string, with a 32-byte output.

#### 4.12.2 Wrapped keys

The origin gives each member the file key and the root in a **wrap** that only that member can open, and that only the origin could make. For a member with static key `M`, the origin with static key `O`:

```
shared = X25519(origin's static secret, M)            = X25519(member's static secret, O)
kek    = first 16 bytes of BLAKE3-derive-key("BEAM02 relay wrap", shared || file_id || O || M)
wrap   = AEGIS-128L(key kek, nonce 16 zero bytes, associated data file_id, plaintext file_key || root)
```

A wrap is 64 bytes: the 48-byte ciphertext and the 16-byte tag. Each `kek` is used for one wrap only, so the fixed nonce is safe. A side MUST reject a low-order `O` or `M`, whose `shared` would not depend on its secret.

The origin makes a wrap for every member whose static key it knows, including members that are offline, and every holder keeps the whole set. That is how a member who was offline gets the file later from whoever is online: any holder can pass on the wrap, but only the origin could have made it.

#### 4.12.3 Giving

A giver offers the file to a member with an ordinary offer (sections 4.1 to 4.3) whose `kind` is `File`, `size` the file's size, `room` the room and `relay` this object:

| Field | Type | Meaning |
|---|---|---|
| `file` | string | The file ID, as 32 lowercase hex characters |
| `origin` | string | The origin's static public key, as 64 lowercase hex characters. Its ID MUST be in `room.members` |

The offer is from the giver, and the receiver decides as for any room file. On acceptance, after message 2:

```
Giver                                                 Receiver
  | 1. wrap record                                       |
  | 2. hash list records                                 |
  | 3. wraps record                                      |
  |----------------------------------------------------->|  opens the wrap, checks the root
  | 4. want record                                       |
  |<-----------------------------------------------------|
  | 5. push record, then the pushed frames               |
  |----------------------------------------------------->|  fetches the rest (4.12.5)
  | 6. acknowledgement record (section 4.8)              |
  |<-----------------------------------------------------|
```

1. **Wrap record**, 64 bytes: the receiver's wrap. The receiver opens it with the key in `origin`. If that fails, it closes the connection.
2. **Hash list records**: the `n` frame hashes in index order, 2,000 to a record (64,000 bytes), and the rest in a last, shorter record. None if `n` is 0. The receiver computes the root from the file ID, the room's `id`, the offer's `name` and `size` and these hashes, and closes the connection if it isn't the root in the wrap. So a giver who isn't the origin can't change the file, its name or its size.
3. **Wraps record**: a count byte, then for each wrap the member's 16-byte ID (raw, not hex) and the 64-byte wrap. At most 32. The receiver keeps those whose IDs are in `room.members`, so that it can give the file on later.
4. **Want record**: `0x00` followed by a bitmap of the chunks the receiver lacks. A bitmap has `ceil(n / 8)` bytes, and bit `i % 8` (the least significant bit first) of byte `i / 8` stands for chunk `i`. Bits past `n` MUST be zero.
5. **Push record**: `0x00` and a bitmap of the chunks the giver will send, which MUST be a subset of the wanted ones. The giver then writes those frames, in index order, with nothing between them, outside Noise as in section 4.7. A giver MAY push none.
6. The receiver fetches every chunk it still lacks from holders (section 4.12.5), while the push arrives. When it holds every chunk, it sends the acknowledgement of section 4.8, `0x01`. If it gives up first, it sends `0x02` and keeps the chunks it has. The giver waits for the acknowledgement without a time limit; the receiver bounds the wait instead.

The origin pushes an even share. With the members other than the origin in `room.members` order, the `j`-th takes chunks `i` with `i mod k = j`, where `k` is how many there are. Members then trade the shares among themselves, and the origin's upload is about one copy of the file. A member that is offline leaves its share with the origin, which serves it on request.

#### 4.12.4 Checking frames

A receiver MUST check every frame it gets, pushed or fetched, against its hash before it stores or forwards it, and MUST discard a frame that doesn't match. Any member holds the file key and could seal a frame that passes AEGIS but differs from the origin's. Only the hash, committed to by the origin's wrap, catches it. A receiver SHOULD stop asking a holder that sent a bad frame, and get the chunk from another.

A receiver stores the frames as they arrive, in any order. When it has all `n`, the file is the frames opened with the file key as in section 4.7, except that they are not in index order on the wire.

#### 4.12.5 Chunk requests

A member fetches chunks from a holder over a connection whose offer has the kind `{"Chunks":{"file":"<file ID>"}}`, `size` 0, `room` the room and no `relay`. The holder answers without asking its user:

- It replies with error code 5 if it doesn't hold the file, if the offer's room `id` isn't the file's, or if the requester isn't in the member list the holder got with the file. The member list in the offer doesn't count.
- It MAY reply with error code 4 when it is serving too many members. The reference implementation serves 8 at once.
- Otherwise it accepts with message 2.

The requester then sends records, one at a time, each answered before the next:

| Request | Plaintext | Answer |
|---|---|---|
| Have | `0x01` and a bitmap of chunks the requester wants | A record: `0x00` and the bitmap of those the holder holds now |
| Get | `0x02` and the `u64` chunk index | A record `0x01`, then the frame outside Noise; or a record `0x00` when the holder doesn't hold that chunk |

Either side closes the connection when done. The reference implementation's holder closes it after 30 seconds without a request. A holder MAY hold only some of the chunks, including while it is still receiving the file itself.

The reference implementation's receiver asks each reachable member what it holds, then asks each chunk of the member that holds it and has served it least, at most 4 chunks from one member before it asks again. It asks the origin only for chunks no other member has, once its own push has ended and no member has gained a chunk for 500 ms. It gives up after 30 seconds in which no member has gained a chunk.

#### 4.12.6 Compatibility

Relayed room files need no new version. A device that predates them ignores `relay`, as it ignores every unknown field, takes the offer for an ordinary room file and, if its user accepts, rejects the 64-byte wrap record because it expects the 16-byte key record of section 4.5. The transfer fails and the giver sees a closed connection. It rejects a `Chunks` offer as invalid (error code 2). A sender SHOULD send relayed room files only to devices it knows support them.

## 5. Versioning

The magic `BEAM02`, the prologue `BEAM02` and the beacon field `"v":2` identify version 2. Hole punching needs no new version: QUIC carries the same bytes, and a device that doesn't register with `"punch": true` is never sent a punch request. There is no version negotiation. A version 2 receiver closes the connection when it reads any other magic, including `BEAM01`, and ignores beacons without `"v":2`. The one exception is the pairing magic `BEAMPA` (section 7), which carries its own version byte.

## 6. Trust (informative)

How a device decides whom to trust is local policy, outside the wire format. The reference implementation:

- **Pins on first use.** After a transfer with a device succeeds (an authenticated acknowledgement for the sender; a verified payload for the receiver), it saves the device's key as a contact, with the address that worked. Beacons, declines and failed transfers never create or change a contact.
- **Dials pinned contacts by their pinned key**, at the last authenticated address first.
- **Treats a different key as a different device.** A key using a saved contact's name is shown separately, with a warning. The original contact and its key stay as they were. If a saved contact has the sender's ID but another key, which only corrupt state or a hash collision can cause, it closes the connection without replying, before any other policy.
- **Lets users verify.** Comparing safety numbers marks exactly the compared key as verified, and so does pairing with a code (section 7). A device can be verified before the first transfer.
- **Can accept only from contacts.** When the user turns this on, offers from keys that aren't saved contacts get error code 1 before any prompt.
- **Takes text and media from verified contacts without a prompt.** The app accepts a direct message, and an image, video or audio file of at most 500 MB, from a verified contact without asking. It knows media by the file name's extension. Other files, bigger media and everything from unverified devices still ask.

## 7. Pairing

Pairing is optional. It lets two users verify each other's devices by typing a six-digit code instead of comparing safety numbers (section 3.1). It uses its own connection on the device's transfer port, or on a punched path (sections 3.8 and 4.11) when the devices are on different networks. Transfers and beacons carry nothing about pairing.

One device, the **responder**, shows a code. The user types it on the other device, the **initiator**, which connects to the responder. The exchange:

```
Initiator                                             Responder
  | "BEAMPA", version, session ID, Noise XX message 1    |
  |----------------------------------------------------->|  takes one of the code's attempts
  | 0x01, Noise XX message 2 (or 0x02 refusal)           |
  |<-----------------------------------------------------|
  | Noise XX message 3                                   |
  |----------------------------------------------------->|  both static keys are now proven
  | record 1: SPAKE2 message A                           |
  |----------------------------------------------------->|
  | record 2: SPAKE2 message B                           |
  |<-----------------------------------------------------|
  | record 3: initiator confirmation, name               |
  |----------------------------------------------------->|  checks it, uses up the code
  | record 4: 0x01, responder confirmation, name         |
  |<-----------------------------------------------------|
```

### 7.1 Codes

- A code is six decimal digits, drawn uniformly at random from the operating system's random source. It is shown as two groups of three, for example `482 913`. The initiator SHOULD accept spaces and dashes in what the user types and MUST use only the six ASCII digits.
- The responder keeps the code in memory only. It MUST stop accepting it after 120 seconds, after 3 runs, or when the user cancels, and MUST use it up after one successful run. A run is every connection whose first flight passes the version, length and low-order checks (section 7.2), whatever its address and whether or not it gets as far as a guess. The responder runs one pairing at a time.
- A device answers pairing connections only while it shows a code. It does so whatever its contacts-only setting (section 6), and while it shows a code it accepts punch requests from any key, so a device on another network can pair. An offer over such a path is still held to contacts-only.
- The initiator tries the responder's TCP addresses first and punches (section 3.8) only when none of them accepts a connection, so one pairing never spends more than one run. R runs one punch attempt per sender key at a time (section 3.8), so an initiator that tries again over a punched path before its first attempt ends gets `"busy"`.

### 7.2 Connection

The initiator connects and sends:

| Bytes | Content |
|---|---|
| 6 | Magic: the ASCII characters `BEAMPA` |
| 1 | Version: `0x01` |
| 16 | Session ID: random, new for every connection |
| 2 | `u16` length of the Noise message, which MUST be 32 |
| 32 | Noise message 1 (`e`) |

The handshake is Noise `Noise_XX_25519_ChaChaPoly_BLAKE2s`. The prologue is the 23 bytes of magic, version and session ID. Every handshake payload is empty. As in section 4.1, each side MUST reject a low-order ephemeral key before processing the message that carries it, and a low-order static key, or its own static key, as soon as it learns the other side's.

The responder reads the whole first flight, then answers with one of the replies below. The exception is refusal code 4: the responder sends it as soon as it has read the version and session ID.

| First byte | Meaning | Following bytes |
|---|---|---|
| `0x01` | Go ahead | `u16` length, which MUST be 96, then Noise message 2 (`e, ee, s, es`) |
| `0x02` | Refused | `u16` refusal code, `u16` reason length (at most 256), the reason in UTF-8. The responder closes the connection |

Refusal codes:

| Code | Meaning |
|---|---|
| 1 | No code is showing, or it expired or was cancelled |
| 2 | The code has used all its runs |
| 3 | Another pairing is in progress |
| 4 | Unsupported pairing version |

Refusals come before any authentication, so the initiator MUST treat them only as advice.

After message 2, the initiator sends a `u16` length, which MUST be 64, then Noise message 3 (`s, se`). Both sides then split the Noise state into transport cipher states, as in section 4.4. Each record that follows is a `u16` length, 16 to 256, then a Noise transport message.

### 7.3 SPAKE2 and key confirmation

The devices run SPAKE2 over the Ed25519 group, as defined by python-spake2 and the RustCrypto `spake2` crate version 0.5.0-pre.0, in its asymmetric mode:

- The initiator is side A and the responder is side B. `idA` is the initiator's static public key and `idB` the responder's: 32 bytes each.
- The password is the six ASCII digits. Its scalar is `HKDF-SHA256(salt = "", ikm = password, info = "SPAKE2 pw")` expanded to 48 bytes, read as a big-endian integer and reduced modulo the group order.
- The blinding points `M` and `N`, as compressed Edwards points, are `15cfd18e385952982b6a8f8c7854963b58e34388c8e6dae891db756481a02312` and `f04f2e7eb734b2a8f8b472eaf9c3c632576ac64aea650b496a8a20ff00e583c3`.
- A SPAKE2 message is 33 bytes: the side byte (`0x41` for A, `0x42` for B), then a compressed Edwards point `X` or `Y`.
- The shared key is `K = SHA-256(SHA-256(password) || SHA-256(idA) || SHA-256(idB) || X || Y || Z)`, where `Z` is the compressed shared point.

Each side MUST reject a SPAKE2 message that is not 33 bytes, has the wrong side byte, or has a point that doesn't decompress, has small order, or is outside the prime-order subgroup.

The confirmations are:

```
T         = BLAKE3 derive_key("beam v2 pairing transcript",
              "BEAMPA" || version || session ID || Noise handshake hash (32)
              || initiator static key || responder static key
              || SPAKE2 message A (33) || SPAKE2 message B (33))
ck        = BLAKE3 derive_key("beam v2 pairing confirmation", K)
confirm_I = BLAKE3 keyed_hash(ck, "initiator" || T)
confirm_R = BLAKE3 keyed_hash(ck, "responder" || T)
```

The records:

| Record | Direction | Content |
|---|---|---|
| 1 | Initiator to responder | SPAKE2 message A |
| 2 | Responder to initiator | SPAKE2 message B |
| 3 | Initiator to responder | `confirm_I` (32 bytes), then the initiator's name, at most 128 bytes of UTF-8 |
| 4 | Responder to initiator | One status byte, then for `0x01` `confirm_R` (32 bytes) and the responder's name |

The responder checks `confirm_I` in constant time. If it is wrong, it sends status `0x02` (wrong code) and closes; the run still counts. If it is right but the code was cancelled or expired meanwhile, it sends `0x03` and closes. Otherwise it uses up the code, sends `0x01` with `confirm_R` and its name, and saves the initiator's static key as a verified contact. If `confirm_I` is right but record 3's name isn't valid UTF-8 or is longer than 128 bytes, it closes without a status; the run counts and the code is not used up. The initiator checks `confirm_R` in constant time, then saves the responder's static key as a verified contact, with the address it connected to, or with no address over a punched path (section 4.11). The responder saves no address, because it only saw the initiator's outgoing port.

Neither side changes any saved state when a run fails.

### 7.4 Properties

- An active attacker gets one guess at the code per run, so at most 3 in 1,000,000 per code shown. A passive listener learns nothing about the code.
- Noise `XX` proves that each side holds the static key it presents. The SPAKE2 identities and the confirmations bind both static keys, and the confirmations also bind the Noise handshake hash and the session ID. An attacker who relays the SPAKE2 records between two separate Noise sessions therefore fails confirmation, even if both users typed the right code.
- Refusals and the wrong-code status are not proof of anything. An attacker can use up a code's runs or keep the responder busy; the user then shows a new code.
- Record 3 sends the initiator's name before the responder has confirmed. Names are public in beacons anyway.
- The RustCrypto `spake2` crate has had no independent audit. It does raw key agreement only and accepts any point that decompresses; the confirmation and the point checks above are Beam's own.
- There are no test vectors for pairing yet.

## 8. Constants

| Name | Value |
|---|---|
| Discovery UDP port | 47999 |
| Multicast group | 239.255.42.99 |
| Beacon interval | 1 second |
| Subnet sweep interval | 10 seconds |
| Largest subnet swept | /22 |
| Peer online timeout | 5 seconds |
| Maximum beacon size | 1,200 bytes |
| Maximum name | 128 bytes |
| Maximum file name | 255 bytes |
| Room `id` length | 32 lowercase hex characters |
| Maximum room name | 64 bytes |
| Maximum room members | 32 |
| Relay file ID and file key | 16 bytes each |
| Relay wrap | 64 bytes |
| Most chunks in a relayed file | 500,000 |
| Hashes per hash list record | 2,000 |
| Relay key derivation contexts | `BEAM02 relay manifest`, `BEAM02 relay wrap` |
| Discovery server registration lifetime | 60 seconds |
| Discovery server re-registration interval | 20 seconds |
| Oldest discovery server list entry a client uses | 30 seconds |
| Discovery server maximum request body | 4,096 bytes |
| Discovery server socket read and write timeout (reference server) | 10 seconds |
| Discovery server list fetch interval (reference implementation) | 2 seconds |
| Devices per discovery server (reference server) | 10,000 |
| Devices per client IP address on a discovery server (reference server) | 32 |
| Peers recorded (reference implementation) | 256 |
| Port mapping lease asked for | 600 seconds |
| Port mapping renewal | every 300 seconds |
| Port mapping retry after a failure | 60 seconds |
| NAT-PMP port | UDP 5351 |
| Punch request and answer lifetime | 30 seconds |
| Punch requests per device, and per client IP address | 8 |
| Live punch requests per server (reference server) | 10,000 |
| Maximum relayed punch message | 1,024 bytes |
| Maximum punch payload | 512 bytes |
| Punch prologue | `BEAM02-punch` followed by `punch_id` |
| Mailbox poll interval | 2 seconds |
| Answer poll (sender) | every 500 ms, for up to 8 seconds |
| Punch clock skew and replay window | 600 seconds |
| Punch attempts a receiver runs at once | 2 |
| Punch attempts per sender key | one at a time |
| Probe interval | 100 ms for the first second, then 250 ms |
| Probe window | 6 seconds for S, 8 seconds for R |
| STUN round | 2,500 ms, resent at 500 and 1,500 ms |
| Probe length and magic | 47 bytes, `BEAMP2` |
| Punch attempt limit (sender) | 20 seconds, checked between steps |
| QUIC ALPN | `beam02` |
| QUIC handshake timeout | 5 seconds |
| QUIC keep-alive | 5 seconds |
| QUIC idle timeout | 30 seconds |
| QUIC close wait (R) | 2 seconds |
| Magic and Noise prologue | `BEAM02` |
| Pairing magic and version | `BEAMPA`, `0x01` |
| Pairing Noise protocol | `Noise_XX_25519_ChaChaPoly_BLAKE2s` |
| Pairing code lifetime | 120 seconds |
| Pairing runs per code | 3 |
| Largest pairing record | 256 bytes |
| Noise protocol | `Noise_IK_25519_ChaChaPoly_BLAKE2s` |
| Maximum offer | 4,096 bytes |
| Message 1 length | 97 to 4,192 bytes |
| Message 2 length | 48 bytes |
| Key record length | 32 bytes |
| TCP data phase inactivity timeout (reference implementation) | 60 seconds |
| Acknowledgement record length | 17 bytes |
| Maximum error reason | 256 bytes |
| Maximum text payload | 16 MiB |
| Chunk size | 4 MiB |
| Maximum `plain_len` | 16 MiB |
| Maximum `body_len` | 16,843,073 bytes |
| Transfer key, nonce and tag size | 16 bytes each |
| ID length | 16 bytes (32 hex characters) |
| Safety number | 16 decimal digits |
| Safety number prefix | `beam v2 fingerprint` |

## 9. Changes from version 1

- Devices have static keys; the ID is derived from the key; beacons carry the key and `"v":2`, and are at most 1,200 bytes.
- The offer is encrypted inside Noise message 1 instead of sent in clear. It loses `pubkey`, and `port` becomes required.
- The receiver proves its identity in Noise message 2, so the reply after accept changed. The error reply gained a code and a 256-byte limit.
- The transfer key is random and travels inside Noise, replacing the BLAKE3 derivation from ephemeral keys.
- The acknowledgement is an authenticated record and can report failure.

## 10. Security properties

Version 2 protects against an attacker who can listen to, block, change and inject traffic on the network, once the sender has the right key for the receiver:

- **Authentication.** The receiver learns the sender's static key from message 1, and the sender learns that the receiver holds the expected key from message 2. An attacker without a device's static secret cannot impersonate it to a device that has its key, and cannot complete a transfer in its place.
- **Confidentiality.** The offer, the transfer key and the payload are encrypted. An attacker who substitutes for the receiver cannot read the offer, because message 1 is encrypted to the expected receiver's key.
- **Integrity.** A changed message, record or frame fails authentication. A frame moved or copied from another transfer fails, because every transfer has its own key and the index is in the nonce and the authenticated header. A truncated stream is detected.
- **Delivery.** Only the receiver can produce the acknowledgement that tells the sender a transfer was delivered.

Version 2 does not protect against the following:

- **The first contact.** A device learns a new device's key from a beacon, which anyone can forge. If the user picks a forged device for a first send, the offer goes to the attacker. Pairing with a code (section 7) or comparing safety numbers before the first send closes the gap.
- **Unauthenticated replies.** An attacker can forge a decline or an error and stop a transfer.
- **Metadata.** Beacons show names, keys and who is present. A listener still sees who connects to whom, when, and roughly how much data moves; frame lengths show how well each chunk compressed.
- **Later key theft.** Message 1 is encrypted with the receiver's static key (the `es` and `ss` tokens) and the sender's ephemeral key. Someone who later steals the receiver's static secret can decrypt recorded offers, but not payloads: the transfer key is protected by the `ee` and `se` exchanges.
- **Denial of service.** An attacker can close connections, send false beacons or flood a device with connections.
- **Names.** Display names are whatever each device says.
- **Room membership.** The sender of a room message is authenticated, but what it says about the room is its claim. A room `id` is not a secret and proves nothing: any device that knows it can post into the room and send a member list that adds anyone, and a member list can name devices that never joined. Receivers decide locally whom to treat as a member. Like the rest of the offer, the room's name and member list can be read by someone who later steals the receiver's static secret and has recorded message 1.
- **Compromised devices.** A stolen static secret lets the thief impersonate that device.
- **Relayed room files and forward secrecy.** A relayed file has one key for every member, and the frames between members are protected by that key alone, outside Noise. Anyone who holds the file key can read the file, and any member can pass it to anyone. Recorded frames stay safe from someone who later steals a static secret only as long as they can't get the file key, and the file key is wrapped with the static keys of the origin and each member (section 4.12.2), so it has no forward secrecy at rest: someone who steals the origin's or a member's static secret and gets that member's wrap, which every holder keeps, can open the file key. The reference implementation keeps wraps sealed under the profile's master key. On the wire the wraps travel inside Noise, so a passive listener who later steals a static secret still learns nothing. The reference implementation accepts this for rooms, whose members hold the file anyway.
- **Relayed room files and members.** A member can't change a relayed file, its name or its size (section 4.12.4), but can withhold chunks, serve them slowly, or refuse to serve. A receiver that can't get a chunk from anyone keeps what it has and can finish later. A member can see which members fetch which chunks from it.
- **Punching metadata.** The discovery server sees which device ID someone wants to reach and when, and the IP address each request and answer came from, but not who is asking: message 1 encrypts the sender's key. Anyone can read a mailbox and learn which device is being reached and when, but not from where: the mailbox holds only `punch_id`, `msg` and `age_ms`. The STUN operator sees each punch socket's public endpoint. Anyone on the path can see STUN, probes and QUIC with ALPN `beam02`.
- **Punching denial of service.** Anyone can keep a device's mailbox full by posting 8 requests to it every 30 seconds, from one IP address, which blocks punching to it, as a false registration can block TCP. While a device shows a pairing code, R accepts punch requests from any key (section 7.1). A request from a device R accepts makes R send at most a few kilobytes of probes to the endpoints it names, and nothing more until a valid probe arrives.

Other points an implementer should know:

- The transfer key is 128 bits long.
- A nonce is never used twice under one transfer key, because the key is new for every transfer and the index increases by one per frame.
- A nonce is never used twice under one relay file key, because only the origin seals, once per chunk, and members forward the stored frames without sealing again (section 4.12.1).
- The limits in section 8 bound the memory a peer can make a device allocate before authentication: 4,192 bytes for message 1.

## 11. Where the reference implementation differs

The reference implementation is more lenient than this document in the places below. The first two concern data that has already passed authentication, so only the legitimate sender can trigger them.

1. For a compressed chunk, it accepts decompressed data that is shorter than `plain_len`. It treats `plain_len` as an upper bound. The check of the total against `size` still applies.
2. It does not check that every chunk except the last is exactly 4 MiB. It checks the number of frames and the total length.
3. Where this document requires a JSON object (beacons, discovery server request bodies, the offer and message 1's punch payload), it also accepts a JSON array that lists the fields in the order this document gives them. In the offer it also accepts `"room":null` as no room, `"kind":{"Text":null}` as `"Text"`, `"kind":{"File":["<name>"]}` as a file, and an unknown field that appears twice.
4. It accepts a text payload that isn't valid UTF-8, and replaces the invalid bytes with U+FFFD.

How the reference implementation stores received files on disk is not part of the protocol. It stores a relayed file's frames in the order they arrived, so its reader accepts frames in any order, each exactly once.

## 12. Test vectors

`docs/test-vectors.json` holds the vectors in machine-readable form. Byte strings are lowercase hex. The test `spec_test_vectors` in `crates/beam-proto/src/auth.rs` checks the reference implementation against the file, and `room_offer_vector` in `crates/beam-proto/src/net.rs` checks the room offer.

### 12.1 Identity

The static key pairs are the ones in RFC 7748, section 6.1.

```
sender secret key    77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a
sender public key    8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a
sender ID            c120c662fd009e925d9934ed0ab882ab
receiver secret key  5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb
receiver public key  de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f
receiver ID          b62d0dc0ab0c851a6e34e79d1f3f15d3
safety number        6745 2217 2237 2652
```

### 12.2 Complete transfer

A text message, `Hello, Beam!`, from the sender to the receiver of section 12.1. The ephemeral secrets are fixed only to make the bytes reproducible: `20 21 … 3f` for the sender and `40 41 … 5f` for the receiver. The transfer key is `000102030405060708090a0b0c0d0e0f`. The offer is the example in section 4.2, 103 bytes.

```
Sender:    4245414d3032                          magic
           c700                                  message 1 length, 199
           358072d6365880d1 ...                  Noise message 1 (see the JSON file)

Receiver:  01 3000                               accepted, message 2 length 48
           79a631eede1bf9c9 ...                  Noise message 2

Sender:    2000 8434ec3be8ae65b6 ...             key record, length 32
           0000000000000000 0c000000 1c000000    frame 0 header
           e25855b180eab350ad8d7c7c              ciphertext
           60d3e3ef5b3714951f388c59fcba4692      tag

Receiver:  1100 82bf63cd3c88bee1 ...             acknowledgement record, length 17, status 0x01
```

The file also has a decline, an error reply with code 1, the low-order encodings a device must reject, and the two frame vectors below.

### 12.3 Raw frame

```
key        000102030405060708090a0b0c0d0e0f
index      3
chunk      61747461636b206174206461776e                  "attack at dawn"
header     0300000000000000 0e000000 1e000000
ciphertext 2f1e879a48e9337cffe9bb7bb8cb
tag        3931165cee9c2e1325fbf31b3cf8ef5c
```

### 12.4 Compressed frame

The chunk is the 5 bytes `beam ` repeated 20 times, 100 bytes in total. Another LZ4 encoder can produce different bytes for the same chunk, so an implementation is required to decode this frame, not to produce it.

```
key        000102030405060708090a0b0c0d0e0f
index      1
LZ4 block  5f6265616d2005004660206265616d20
header     0100000000000000 64000000 20000080
ciphertext e9d89eeaf07543a748995a6231999dce
tag        5873f9b52fb4849fe2fbc5e1dc0a1098
```

### 12.5 Offer with a room

The offer from section 12.2 with a room whose members are the two devices of section 12.1. Without `room`, it is exactly the offer of section 12.2. The machine-readable copy is `room_offer` in `docs/test-vectors.json`.

```json
{"from_id":"c120c662fd009e925d9934ed0ab882ab","from_name":"Alice","kind":"Text","size":12,"port":50000,"room":{"id":"5a1e0f3c9b7d42e6a8c4f0b2d6e8a1c3","name":"Design team","members":["c120c662fd009e925d9934ed0ab882ab","b62d0dc0ab0c851a6e34e79d1f3f15d3"]}}
```

### 12.6 Relayed room file

The sender of section 12.1 is the origin and the receiver a member. The file is the 12 bytes `Hello, room!`, one chunk, in the room of section 12.5, named `hello.txt`. The machine-readable copy, with the offer and a chunk request as JSON, is `relay` in `docs/test-vectors.json`.

```
file ID         000102030405060708090a0b0c0d0e0f
file key        101112131415161718191a1b1c1d1e1f
frame 0         0000000000000000 0c000000 1c000000
                6324360354ed96aaf6f03a73
                b319c9aa4e28dcb27e88b30521ca0878
frame hash      58a6d3d0ec6cb39005aace5a87edc4170486f0cabd18c4165586136468f5e746
manifest root   732c9a2d19c07613495b6e6e526db70ad99516f31cace8d0ae79291a2d11d14d
shared          4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742
kek             e2fd173d195ab3ccff76424ce489aefd
wrap            e20c28d45610f1601cd2274e23c3d6734e96fd9f23966897745f3361b5723ad7
                df7f54872077027cfe9967273abd834b061fccf0c2c90b422c8101f24afce10d
```

The shared value is the X25519 example of RFC 7748, section 6.1.

## 13. References

- RFC 2119, Key words for use in RFCs to indicate requirement levels.
- RFC 4787, NAT behavioral requirements for unicast UDP.
- RFC 8489, Session Traversal Utilities for NAT (STUN).
- RFC 9000, QUIC: a UDP-based multiplexed and secure transport. RFC 9001, Using TLS to secure QUIC.
- RFC 7748, Elliptic curves for security. Defines X25519.
- RFC 10032, The AEGIS family of authenticated encryption algorithms. Defines AEGIS-128L.
- The Noise Protocol Framework, revision 34, https://noiseprotocol.org/noise.html. Defines the IK and XX patterns, ChaChaPoly and BLAKE2s.
- RFC 9382, SPAKE2, a password-authenticated key exchange. Beam's pairing follows its key confirmation advice, but uses the python-spake2 construction, not the RFC's parameters.
- python-spake2, https://github.com/warner/python-spake2, and RustCrypto `spake2`, https://github.com/RustCrypto/PAKEs. The SPAKE2 construction pairing uses.
- BLAKE3 specification, https://github.com/BLAKE3-team/BLAKE3-specs.
- LZ4 block format, https://github.com/lz4/lz4/blob/dev/doc/lz4_Block_format.md.
