# Beam tech stack

## Language and UI

| Piece | Choice |
|---|---|
| Language | Rust, 2024 edition |
| Layout | Cargo workspace: `beam-proto` (protocol), `beam-store` (profiles), `beam-gui` (app), `beam-cli` (`beam` command), `beam-server` (discovery server) |
| UI | eframe / egui 0.38, immediate-mode native window |
| File picker | rfd 0.18, the system's native open and save dialogs |
| Image previews | image 0.25, decoding PNG, JPEG, GIF, WebP, BMP and TIFF |
| UI tests | egui_kittest 0.38, which runs app instances headlessly in one process |
| Command line | clap 4 (derive) for the `beam` command's arguments and help. ctrlc 3.5 so that a `beam` command listed on the discovery server removes its router forward on Ctrl-C |

## Encryption

| Piece | Choice | Why |
|---|---|---|
| Cipher | AEGIS-128L (`aegis` 0.9, C backend) | The fastest AEAD on CPUs with AES instructions. It runs several times faster than AES-GCM |
| Key size | 128-bit | Faster than 256-bit. This was a deliberate trade of security for speed |
| Device identity | A static X25519 key pair per profile. The device ID is the first 16 bytes of BLAKE3 of the public key, in hex | Keys are generated with `snow` and rebuilt from the saved secret with `x25519-dalek` 3 |
| Authentication | Noise `Noise_IK_25519_ChaChaPoly_BLAKE2s` (`snow` 0.10, pure-Rust resolver), prologue `BEAM02` | Both static keys are proven in one round trip. The offer is encrypted inside message 1. Beam rejects low-order X25519 keys itself, because snow does not |
| Transfer key | A random 128-bit key per transfer, carried in a Noise transport record | Replaces the BEAM01 BLAKE3 derivation. The bulk path stays on AEGIS |
| Nonce | The chunk index | No random nonce to send. Each transfer key is used once, so indexes never repeat |
| Associated data | The 16-byte frame header | Tampering with the chunk index, length or compression flag fails the tag check |
| Randomness | getrandom 0.4 | OS random source |

Each frame is a 16-byte header, then the ciphertext, then a 16-byte tag. The receiver rejects out-of-order, tampered, truncated and oversized frames.

## Encryption at rest

| What | Where | How |
|---|---|---|
| Master key | macOS Keychain, service "Beam master key", account `profile:<name>` | Written with the `security` CLI. Falls back to a 0600 `master.key` file next to `state.bin` if `security` fails or is missing, as on Linux |
| Profile lock | `~/Library/Application Support/Beam/<profile>/lock` | An OS file lock (`flock`) held while a Beam process has the profile open, so the app and the CLI never write the same history at once |
| Identity secret, contacts with their pinned keys, group rooms, chat history | `~/Library/Application Support/Beam/<profile>/state.bin` | AEGIS-128L under the master key with a random nonce. Written to a temp file, synced, then renamed into place. Schema version 3 |
| Received files | `~/Library/Application Support/Beam/<profile>/files/<name>.beam` | The encrypted frames are stored exactly as they arrived. The transfer key is wrapped with the master key in the file header, so nothing is re-encrypted |

Opening a received file decrypts it to a private temp folder. Image previews are decrypted in memory only.

The paths are the same on Linux. There the master key file sits next to the encrypted state, so encryption at rest doesn't protect against someone who copies the disk.

## Compression

| Piece | Choice | Why |
|---|---|---|
| Codec | LZ4 block format (`lz4_flex` 0.14, pure Rust, checked decode) | The fastest common codec |
| Rule | Each chunk is compressed on its own. A chunk is sent raw if LZ4 saves less than about 3% | Already-compressed files such as JPEG, ZIP and video skip the compression cost |

## Chunking and throughput

| Piece | Choice |
|---|---|
| Chunk size | 4 MiB, with a 16 MiB maximum accepted |
| Parallelism | rayon compresses and encrypts chunks on all cores, in batches |
| Pipeline | A separate thread handles the socket. crossbeam-channel bounded queues connect the stages |
| Measured | 1 GiB over loopback, 14 alternating runs per build on one Mac: BEAM01 (0984ff5) median 3,070 MiB/s, BEAM02 median 2,989 MiB/s (-2.7%, within run-to-run noise of about 9%). The Noise handshake takes about 1.5 ms |

## Networking

| Piece | Choice |
|---|---|
| Transport | Direct TCP between peers, one connection per transfer. When TCP can't reach a device found on the discovery server, QUIC on a hole-punched UDP path. No relay: data never passes through a server |
| Protocol | "BEAM02": Noise IK message 1 carries the encrypted JSON offer. The receiver declines (0x00) or returns an error code and reason (0x02), both unauthenticated and shown as unconfirmed, or accepts with Noise message 2. The sender then sends the transfer key and the encrypted frames in one flight, and the receiver ends with an authenticated acknowledgement. BEAM01 connections and v1 beacons are rejected |
| Trust | Trust on first use. A pin and its endpoint are saved only after an authenticated successful transfer. Beacons are hints and never change saved contacts. A pinned contact is dialled at its last authenticated endpoint first |
| Pairing | Optional six-digit code. Noise `XX` (prologue `BEAMPA`, version, session ID) proves both static keys, then SPAKE2 (`spake2` 0.5.0-pre.0, Ed25519) with the code as password and both keys as identities, then BLAKE3 confirmation MACs in both directions over the session ID, Noise handshake hash, both keys and both SPAKE2 messages. Codes last 120 s and allow 3 runs. The crate is unaudited and does no confirmation or subgroup checks; Beam adds both. Only this feature uses it |
| Verification | Safety number: BLAKE3 of `beam v2 fingerprint` and both raw public keys in lexicographic order; the first 8 bytes as a big-endian integer mod 10^16, shown as four groups of four digits. Confirming marks exactly the compared key verified. Local state only |
| Contacts-only | Optional. Offers from keys that aren't pinned contacts are refused with error code 1 before a prompt, and waiting requests are re-checked when the setting changes |
| Limits | Message 1 up to 4,192 bytes, names up to 128 bytes, file names up to 255. A 10 s handshake deadline, a 120 s decision window, a 10 s key handoff deadline. At most 16 prompts and 64 incoming connections at once. Replayed first messages are refused for 2 minutes |
| Approval | Nothing is sent until the receiver clicks Accept. The request times out after 120 seconds |
| Discovery | A JSON beacon (v2: ID, name, TCP port, static public key; at most 1,200 bytes) on UDP port 47999 every second. It goes out by multicast to 239.255.42.99, subnet broadcast, unicast to known contacts and typed-in IPs, and a unicast sweep of the local subnet every 10 seconds. The ID must match the key |
| Discovery server | Optional, off by default. `beam-server` is a tiny_http 0.12 server that holds registrations in memory for 60 s and lists them to anyone. It also relays the encrypted messages that set up hole punching, for 30 s each. Clients use ureq 3 |
| Port mapping | While listed on the server, the device asks its router to forward the transfer port: NAT-PMP first, then UPnP IGD with igd-next 0.18. The 10-minute lease is renewed while Beam runs and removed when it stops |
| STUN | Binding requests with no attributes, so they don't name Beam. `stun.cloudflare.com` and `turn.cloudflare.com` are asked together, which shows whether the NAT keeps one port per socket. Google's `stun.l.google.com` is asked only when neither answers |
| Hole punching | Both devices swap public addresses inside a Noise handshake relayed by the discovery server, then send authenticated probes until one gets through. The sender gives up after 20 s |
| QUIC | quinn 0.11 with rustls 0.23 on ring, ALPN `beam02`. Each connection gets a throwaway self-signed certificate from rcgen 0.14 that nobody checks, because the Noise handshake inside the stream authenticates both devices. A tokio 1 runtime stays inside the QUIC module, behind blocking Read and Write. 5 s keep-alive, 30 s idle timeout |
| Rooms | A room message or file goes to each member as its own transfer. The encrypted offer carries the room's ID, name and members, at most 32 including the sender |
| Socket setup | socket2 0.6 for SO_REUSEPORT and multicast options. if-addrs to list network interfaces |
| Serialization | serde and serde_json for offers, beacons, saved state and discovery-server requests |

## Security limits

- First contact is trust on first use: a fake beacon can get a first offer sent to the wrong device. Pinned contacts can't be impersonated.
- Declines and pre-accept errors are unauthenticated.
- Names, public keys, timing, endpoints and approximate sizes are visible on the network.
- Later theft of a receiver's static key exposes recorded first-message offers, not payloads.
- Transfer keys are 128-bit, not 256-bit.
- Received file names are visible on disk. The contents are not.

## Build settings

- Release builds use thin LTO and one codegen unit.
- Tests build at `opt-level = 3`, so transfer tests run at full speed.
