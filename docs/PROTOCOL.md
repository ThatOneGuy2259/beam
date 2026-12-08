# Beam protocol, version 1

This document specifies the Beam protocol as the reference implementation in this repository speaks it today. A second implementation written from this document alone should interoperate with the reference implementation.

Version 1 has no peer authentication. Issue #2 adds it, and that work will produce a new protocol version and a revision of this document.

## 1. Overview

Beam sends text messages and files between devices on one local network. It has two parts:

- **Discovery.** Each device announces itself with a UDP beacon. Section 3.
- **Transfer.** The sender opens one TCP connection per message or file. It sends an offer, the receiving user accepts or declines, both sides derive a key, and the sender streams the payload as encrypted frames. Section 4.

Transfers go directly between devices. An optional discovery server, section 3.4, helps devices on different networks find each other, but no transfer data passes through it. A device is both a sender and a receiver.

## 2. Conventions

The words MUST, MUST NOT, SHOULD and MAY have the meanings given in RFC 2119.

- All multi-byte integers are unsigned and little-endian.
- `u16`, `u32` and `u64` are integers of 2, 4 and 8 bytes.
- `a || b` is the concatenation of byte strings `a` and `b`.
- Byte values are written in hexadecimal, for example `0x01`.
- 1 KiB is 1,024 bytes and 1 MiB is 1,048,576 bytes.
- JSON text is UTF-8 without a byte order mark.

"Reference implementation" means the Rust code in the `beam-proto` crate: `crates/beam-proto/src/discovery.rs`, `crates/beam-proto/src/net.rs` and `crates/beam-proto/src/crypto.rs`.

## 3. Discovery

Discovery is IPv4 only. It uses UDP port 47999.

### 3.1 Beacon format

A beacon is one UDP datagram that holds one JSON object:

```json
{"app":"beam","id":"00112233445566778899aabbccddeeff","name":"Alice","port":50000}
```

| Field | Type | Meaning |
|---|---|---|
| `app` | string | MUST be `"beam"` |
| `id` | string | The device's stable identifier. Opaque to the protocol. The reference implementation uses 16 random bytes as 32 lowercase hex characters, generated once per profile |
| `name` | string | Display name. It can change at any time |
| `port` | integer, 0 to 65535 | The TCP port on which the device accepts transfers |

All four fields are required. A receiver MUST ignore fields it does not know. A beacon MUST NOT exceed 2,048 bytes.

### 3.2 Sending beacons

A device SHOULD send its beacon once per second to each of these destinations, all on UDP port 47999:

1. The multicast group 239.255.42.99, on the loopback interface and on every IPv4 interface, with a TTL of 1.
2. The broadcast address of every IPv4 interface that has one.
3. The IPv4 address of every peer it has heard a beacon from, every saved contact, and every address the user entered by hand.

Every tenth second, a device SHOULD also send its beacon to every host address of each subnet it is attached to, if the subnet's prefix is /22 or longer. The sweep skips the device's own address, the network address and the broadcast address. The sweep exists because many Wi-Fi networks drop multicast and broadcast traffic between clients.

### 3.3 Receiving beacons

A device listens on UDP port 47999 and joins the multicast group on every interface. For each datagram:

1. If the datagram is not a valid beacon, ignore it.
2. If `app` is not `"beam"`, ignore it.
3. If `id` equals the device's own `id`, ignore it.
4. Otherwise record the peer. The peer's transfer address is the datagram's source IP address combined with the beacon's `port`.

When a device records a peer `id` it has not seen since it started, it SHOULD send its own beacon to the datagram's source IP address on port 47999 at once. This lets two devices find each other when traffic gets through in only one direction.

A peer counts as online while its last beacon is less than 5 seconds old.

Beacons are not authenticated. Section 7 covers what follows from that.

### 3.4 Discovery server

A discovery server lets devices on different networks find each other. It is optional. Devices on the same network find each other with beacons alone. The server only records where devices are. No transfer data passes through it.

The server speaks HTTP/1.1. Request and response bodies are JSON. Every error response has a status code of 400 or above and the body `{"error": "<reason>"}`.

**Register.** `POST /v1/register` with the body:

```json
{"id":"00112233445566778899aabbccddeeff","name":"Alice","port":50000}
```

| Field | Rule |
|---|---|
| `id` | 1 to 64 characters, each an ASCII letter, a digit, `-` or `_` |
| `name` | 1 to 64 characters, not only spaces, with no control characters |
| `port` | 1 to 65535. The device's TCP transfer port |

The server records the device with the public IP address the request came from, and answers:

```json
{"ip":"198.51.100.4","ttl_secs":60}
```

`ip` is the address the server recorded, which lets a device learn its own public address. A registration lasts `ttl_secs` seconds. A device that wants to stay listed SHOULD register again every 20 seconds. A new registration for an `id` replaces the old one.

| Status | Meaning |
|---|---|
| 200 | Registered |
| 400 | The body is not valid JSON or breaks a rule above |
| 413 | The body is larger than 4,096 bytes |
| 503 | The server holds its maximum number of devices, 10,000 in the reference server |

**List.** `GET /v1/peers` returns every device whose registration has not expired:

```json
{"peers":[{"id":"00112233445566778899aabbccddeeff","name":"Alice","ip":"198.51.100.4","port":50000,"age_secs":12}]}
```

`age_secs` is the time since the device last registered. The peer's transfer address is `ip` combined with `port`.

**Public address.** When the server runs behind a Cloudflare tunnel, every request arrives from the tunnel process on the same machine. The server then takes the address from the `CF-Connecting-IP` header. It MUST honour that header only on connections from a loopback address, and use the connection's source address in every other case.

**Security.** Registrations are not authenticated. Any client can register under any `id`, and any client can read the whole list, including every device's name and public IP address. A listed address being reachable is not guaranteed: a router or firewall in front of the device can still block the transfer connection.

## 4. Transfer

Each message or file uses one TCP connection. The sender connects to the receiver's transfer address. The exchange has four steps:

```
Sender                                        Receiver
  | 1. magic, offer length, offer (JSON)         |
  |--------------------------------------------->|
  |                                              |  the user accepts or declines
  | 2. reply                                     |
  |<---------------------------------------------|
  | 3. frames 0 .. n-1                           |
  |--------------------------------------------->|
  | 4. acknowledgement                           |
  |<---------------------------------------------|
```

### 4.1 Offer

The sender generates a fresh X25519 key pair for this transfer (section 4.3) and sends:

| Bytes | Content |
|---|---|
| 6 | Magic: the ASCII characters `BEAM01`, which are `0x42 0x45 0x41 0x4D 0x30 0x31` |
| 4 | `u32` length of the offer in bytes. MUST NOT exceed 65,536 |
| length | The offer, a JSON object |

A receiver that reads a different magic or a length above 65,536 MUST close the connection without replying.

The offer has these fields:

| Field | Type | Meaning |
|---|---|---|
| `from_id` | string | The sender's `id`, as in its beacon |
| `from_name` | string | The sender's display name |
| `kind` | string or object | What is offered. See below |
| `size` | integer, 0 to 2^64 - 1 | Length of the payload in bytes, before compression and encryption |
| `pubkey` | array of 32 integers, each 0 to 255 | The sender's X25519 public key for this transfer |
| `port` | integer, 0 to 65535 | The sender's own transfer port, so that the receiver can reply later. Optional. Absent or 0 means unknown |
| `room` | object | The group room the payload belongs to. Optional. Absent means a 1:1 message. See "Rooms" below |

`kind` is one of:

- The string `"Text"`. The payload is a text message in UTF-8.
- The object `{"File":{"name":"report.pdf"}}`. The payload is the content of a file with that name.

A receiver MUST ignore fields it does not know. The order of fields carries no meaning. `size` can exceed 2^53, so a JSON parser that stores numbers as 64-bit floats will not read large values exactly.

Example of a text offer:

```json
{"from_id":"00112233445566778899aabbccddeeff","from_name":"Alice","kind":"Text","size":12,"pubkey":[133,32,240,9,137,48,167,84,116,139,125,220,180,62,247,90,13,191,58,13,38,56,26,244,235,164,169,142,170,155,78,106],"port":50000}
```

Rules for the receiver:

- Everything in the offer is an unverified claim by the sender.
- The file name is untrusted. The receiver MUST use only its final path component and MUST NOT let the name select a directory. The reference implementation substitutes `file` when the result is empty or `..`.
- A text payload MUST NOT exceed 16 MiB. The receiver refuses a larger text offer with reply `0x02`.

#### Rooms

A group room is a set of devices that share one conversation. A sender delivers a room message by making one ordinary transfer to each member, each with the same `room` field. Nothing else about the transfer changes.

```json
"room":{"id":"5a1e0f3c9b7d42e6a8c4f0b2d6e8a1c3","name":"Design team","members":[{"id":"00112233445566778899aabbccddeeff","name":"Alice"},{"id":"ffeeddccbbaa99887766554433221100","name":"Bob"}]}
```

| Field | Type | Meaning |
|---|---|---|
| `id` | string | Names the room. Exactly 32 lowercase hex characters: 16 random bytes, chosen by whoever creates the room. Knowing it grants nothing |
| `name` | string | The room's display name. 1 to 64 characters, not only white space, with no control characters |
| `members` | array of objects | The sender's current member list, including the sender. At most 100 entries |

Each member is an object with two fields:

| Field | Type | Meaning |
|---|---|---|
| `id` | string | The member's device `id`. 1 to 64 characters, each an ASCII letter, a digit, `-` or `_` |
| `name` | string | The member's display name. 0 to 64 characters, with no control characters |

"Character" means a Unicode scalar value. "Control character" means one in the Unicode general category Cc.

Rules:

- A sender MUST NOT send a `room` that breaks a limit above. Display names have no limit elsewhere, so a sender SHOULD shorten a longer member name to its first 64 characters and drop its control characters.
- `members` MUST contain the sender's `from_id`, and no `id` MAY appear in it twice.
- A receiver that supports rooms MUST check these rules as soon as it has read the offer. If the `room` breaks one, it MUST refuse the offer with reply `0x02` and MUST NOT ask its user. The reference implementation's reason starts with `bad room in offer:`.
- A receiver that supports rooms files the payload under the room with that `id`, not under the 1:1 conversation with the sender. It SHOULD use `members` to learn who else is in the room.
- A receiver that doesn't support rooms ignores the field, as it ignores every unknown field, and treats the payload as a 1:1 message from the sender. Rooms therefore need no new protocol version.

With the limits above, the largest possible `room` is under 36 KiB of JSON. That leaves room for the other fields under the 65,536-byte offer limit.

Section 7 covers what a receiver can and can't trust in a `room`.

### 4.2 Reply

The receiver answers with one of three replies. It MAY take as long as its user needs to decide.

| First byte | Meaning | Following bytes |
|---|---|---|
| `0x00` | Declined | None. The receiver closes the connection |
| `0x01` | Accepted | 32 bytes: the receiver's X25519 public key for this transfer |
| `0x02` | Cannot accept | `u16` length, then that many bytes of UTF-8 text that give the reason. The receiver closes the connection |

The reason in a `0x02` reply is at most 1,000 bytes. It is meant for display to the sending user. The cut at 1,000 bytes can split a multi-byte character, so the sender MUST tolerate invalid UTF-8 at the end.

A sender MUST treat any first byte other than `0x01` and `0x02` as a decline.

The receiver SHOULD make sure it can store the payload before it accepts. The reference implementation creates the destination file first and sends `0x02` if that fails.

Timing in the reference implementation, which other implementations MAY copy:

- The receiver closes the connection if the complete offer has not arrived within 10 seconds.
- The receiver sends `0x00` if its user has not answered within 120 seconds.
- The sender waits for the reply without a time limit.

### 4.3 Key derivation

Each side generates a new X25519 key pair (RFC 7748) for every transfer. A key pair MUST NOT be reused for another transfer.

After the `0x01` reply, both sides hold both public keys and compute:

```
shared      = X25519(own secret key, peer public key)
session_key = first 16 bytes of
              BLAKE3-derive-key(context      = "beam v1 session key",
                                key material = shared || sender_pubkey || receiver_pubkey)
```

- `sender_pubkey` is the `pubkey` from the offer. `receiver_pubkey` is the key from the reply. Both sides use this order.
- The context string is 19 bytes of ASCII with no terminator.
- BLAKE3-derive-key is the key derivation mode of BLAKE3 with its default 32-byte output.
- If `shared` is all zero bytes, the peer sent a low-order public key. The side that detects this MUST abort the transfer. A receiver SHOULD make this check before it sends its reply.

The session key protects exactly one transfer in one direction.

### 4.4 Frames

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

- Key: the session key.
- Nonce: `index` as a `u64`, followed by 8 zero bytes.
- Associated data: the 16 bytes of the frame header.
- Plaintext: the raw or compressed chunk.

The ciphertext has the same length as the data that was encrypted, so `body_len` is that length plus 16.

**Limits.** In every frame:

- `plain_len` MUST NOT exceed 16 MiB (16,777,216).
- `body_len` MUST be at least 16 and MUST NOT exceed 16,843,073, which is 16 MiB + floor(16 MiB / 255) + 64.
- If the LZ4 flag is 0, `body_len - 16` MUST equal `plain_len`.
- If the LZ4 flag is 1, the decompressed data MUST be exactly `plain_len` bytes long.

### 4.5 Frame stream

The sender writes frames 0 to `n - 1` in order, with nothing between them.

The receiver reads exactly `n` frames. It MUST abort the transfer if any of the following is true:

- A frame's `index` is not the next expected number.
- A frame breaks a limit in section 4.4.
- The tag does not verify.
- Decompression fails.
- The total chunk length received so far exceeds `size`.
- After `n` frames, the total chunk length does not equal `size`.

The receiver MUST verify a frame's tag before it uses the frame's content. It MUST NOT show or keep a partial payload after an abort. The reference implementation deletes the partial file.

### 4.6 Acknowledgement

When the receiver has verified and stored every chunk, it sends one byte, `0x01`. The transfer is then complete and both sides close the connection.

The sender MUST treat the transfer as failed if it reads any other byte, or if the connection closes before the byte arrives.

### 4.7 Failure

Version 1 has no error message after the reply. Either side aborts a transfer by closing the TCP connection, and the other side treats a closed connection as a failure. There is no way to resume a transfer. The sender starts again with a new connection and new keys.

## 5. Versioning

The magic `BEAM01` and the context string `beam v1 session key` identify version 1. There is no version negotiation. A version 1 receiver closes the connection when it reads any other magic. The beacon carries no version number.

## 6. Constants

| Name | Value |
|---|---|
| Discovery UDP port | 47999 |
| Multicast group | 239.255.42.99 |
| Beacon interval | 1 second |
| Subnet sweep interval | 10 seconds |
| Largest subnet swept | /22 |
| Peer online timeout | 5 seconds |
| Discovery server registration lifetime | 60 seconds |
| Discovery server re-registration interval | 20 seconds |
| Discovery server maximum request body | 4,096 bytes |
| Maximum beacon size | 2,048 bytes |
| Magic | `BEAM01` |
| Maximum offer size | 65,536 bytes |
| Maximum text payload | 16 MiB |
| Room `id` length | 32 lowercase hex characters |
| Maximum room name | 64 characters |
| Maximum room members | 100 |
| Maximum member `id` | 64 characters |
| Maximum member name | 64 characters |
| Maximum refusal reason | 1,000 bytes |
| Chunk size | 4 MiB |
| Maximum `plain_len` | 16 MiB |
| Maximum `body_len` | 16,843,073 bytes |
| Key, nonce and tag size | 16 bytes each |
| Key derivation context | `beam v1 session key` |

## 7. Security properties

Version 1 protects the payload from an attacker who can only listen:

- The payload is encrypted and authenticated with a key that the listener cannot compute.
- Each transfer uses new key pairs on both sides. A key that leaks later exposes one transfer only.
- A frame that is changed, moved to another position or copied from another transfer fails verification. The index is part of the nonce and of the authenticated header, and every transfer has its own key.
- A stream that is cut short is detected, because the receiver checks the total against `size` and the sender waits for the acknowledgement.

Version 1 does not protect against the following:

- **An active attacker on the network.** Peers are not authenticated. An attacker who can intercept the connection can run one key exchange with each side, then read and change the payload. Neither user sees a sign of it.
- **Impersonation.** `id` and `name` are claims. Any device can send a beacon or an offer that carries another device's `id` and `name`.
- **Room membership.** Everything in `room` is a claim, like `from_id` and `from_name`. A room `id` is not a secret and proves nothing: anyone who learns it can post into the room, and anyone can claim to be a member, post as another member, or send a member list that adds themselves or anyone else. Peer authentication (issue #2) should cover room membership as well as device identity.
- **Metadata.** The offer travels unencrypted. A listener learns the sender's `id` and name, the file name, the payload size and the kind of payload. For a room message it also learns the room's `id`, its name and its whole member list. Beacons show who is present on the network. Frame lengths show how well each chunk compressed.
- **Tampering with the offer or the reply.** Neither is authenticated. The key derivation covers both public keys, so a changed key makes the transfer fail, but a changed name, file name or size goes unnoticed until the stream is checked against `size`.
- **Denial of service.** An attacker can close connections, send false beacons or flood a device with offers.

Other points an implementer should know:

- The key is 128 bits long.
- A nonce is never used twice under one key, because the key is new for every transfer and the index increases by one per frame.
- The limits in section 6 bound the memory a peer can make a device allocate before authentication: 65,536 bytes for an offer and about 16 MiB for a frame.

## 8. Where the reference implementation differs

The reference implementation is more lenient than this document in two places. Both concern data that has already passed authentication, so only the legitimate sender can trigger them.

1. For a compressed chunk, it accepts decompressed data that is shorter than `plain_len`. It treats `plain_len` as an upper bound. The check of the total against `size` still applies.
2. It does not check that every chunk except the last is exactly 4 MiB. It checks the number of frames and the total length.

How the reference implementation stores received files on disk is not part of the protocol.

## 9. Test vectors

`docs/test-vectors.json` holds the vectors in machine-readable form. Byte strings are lowercase hex. The test `spec_test_vectors` in `crates/beam-proto/src/net.rs` checks the reference implementation against the file.

### 9.1 Key derivation

The key pairs are the ones in RFC 7748, section 6.1.

```
sender secret key    77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a
sender public key    8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a
receiver secret key  5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb
receiver public key  de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f
shared               4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742
session key          fcc71add40401ad8cc145af4b26acfea
```

### 9.2 Raw frame

```
key        000102030405060708090a0b0c0d0e0f
index      3
chunk      61747461636b206174206461776e                  "attack at dawn"
header     0300000000000000 0e000000 1e000000
ciphertext 2f1e879a48e9337cffe9bb7bb8cb
tag        3931165cee9c2e1325fbf31b3cf8ef5c
```

### 9.3 Compressed frame

The chunk is the 5 bytes `beam ` repeated 20 times, 100 bytes in total. Another LZ4 encoder can produce different bytes for the same chunk, so an implementation is required to decode this frame, not to produce it.

```
key        000102030405060708090a0b0c0d0e0f
index      1
LZ4 block  5f6265616d2005004660206265616d20
header     0100000000000000 64000000 20000080
ciphertext e9d89eeaf07543a748995a6231999dce
tag        5873f9b52fb4849fe2fbc5e1dc0a1098
```

### 9.4 Complete transfer

A text message, `Hello, Beam!`, with the keys from section 9.1.

```
Sender:    4245414d3031                          magic
           e4000000                              offer length, 228
           7b2266726f6d5f6964223a22 ...          the offer shown in section 4.1

Receiver:  01                                    accepted
           de9edb7d7b7dc1b4d35b61c2ece43537
           3f8343c85b78674dadfc7e146f882b4f      receiver public key

Sender:    0000000000000000 0c000000 1c000000    frame 0 header
           06a715766277ac1202e9c387              ciphertext
           18863b0621f79de46ddf7e1a0d44d53f      tag

Receiver:  01                                    acknowledgement
```

### 9.5 Offer with a room

The text offer from section 9.4, with a room of two members. Without `room`, it serializes exactly as the offer in section 9.4. The machine-readable copy is `room_offer` in `docs/test-vectors.json`.

```json
{"from_id":"00112233445566778899aabbccddeeff","from_name":"Alice","kind":"Text","size":12,"pubkey":[133,32,240,9,137,48,167,84,116,139,125,220,180,62,247,90,13,191,58,13,38,56,26,244,235,164,169,142,170,155,78,106],"port":50000,"room":{"id":"5a1e0f3c9b7d42e6a8c4f0b2d6e8a1c3","name":"Design team","members":[{"id":"00112233445566778899aabbccddeeff","name":"Alice"},{"id":"ffeeddccbbaa99887766554433221100","name":"Bob"}]}}
```

## 10. References

- RFC 2119, Key words for use in RFCs to indicate requirement levels.
- RFC 7748, Elliptic curves for security. Defines X25519.
- RFC 10032, The AEGIS family of authenticated encryption algorithms. Defines AEGIS-128L.
- BLAKE3 specification, https://github.com/BLAKE3-team/BLAKE3-specs. Defines the derive-key mode.
- LZ4 block format, https://github.com/lz4/lz4/blob/dev/doc/lz4_Block_format.md.
