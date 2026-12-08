# Beam tech stack

## Language and UI

| Piece | Choice |
|---|---|
| Language | Rust, 2024 edition |
| Layout | Cargo workspace: `beam-proto` (protocol), `beam-store` (profiles), `beam-gui` (app), `beam-cli` (`beam` command) |
| UI | eframe / egui 0.38, immediate-mode native window |
| File picker | rfd 0.18, the native macOS open and save dialogs |
| Image previews | image 0.25, decoding PNG, JPEG, GIF, WebP, BMP and TIFF |
| UI tests | egui_kittest 0.38, which runs app instances headlessly in one process |
| Command line | clap 4 (derive) for the `beam` command's arguments and help |

## Encryption

| Piece | Choice | Why |
|---|---|---|
| Cipher | AEGIS-128L (`aegis` 0.9, C backend) | The fastest AEAD on CPUs with AES instructions. It runs several times faster than AES-GCM |
| Key size | 128-bit | Faster than 256-bit. This was a deliberate trade of security for speed |
| Key exchange | X25519 (`x25519-dalek` 3), a new ephemeral key pair for every transfer | One round trip. Each transfer gets a fresh key |
| Key derivation | BLAKE3 `derive_key` over the shared secret and both public keys | Fast. Ties the key to both public keys used in that transfer |
| Nonce | The chunk index | No random nonce to send. Each transfer key is used once, so indexes never repeat |
| Associated data | The 16-byte frame header | Tampering with the chunk index, length or compression flag fails the tag check |
| Randomness | getrandom 0.4 | OS random source |

Each frame is a 16-byte header, then the ciphertext, then a 16-byte tag. The receiver rejects out-of-order, tampered, truncated and oversized frames.

## Encryption at rest

| What | Where | How |
|---|---|---|
| Master key | macOS Keychain, service "Beam master key", account `profile:<name>` | Written with the `security` CLI. Falls back to a 0600 key file if the Keychain is unavailable |
| Profile lock | `~/Library/Application Support/Beam/<profile>/lock` | An OS file lock (`flock`) held while a Beam process has the profile open, so the app and the CLI never write the same history at once |
| Contacts and chat history | `~/Library/Application Support/Beam/<profile>/state.bin` | AEGIS-128L under the master key with a random nonce. Written to a temp file, then renamed into place |
| Received files | `~/Library/Application Support/Beam/<profile>/files/<name>.beam` | The encrypted frames are stored exactly as they arrived. The transfer key is wrapped with the master key in the file header, so nothing is re-encrypted |

Opening a received file decrypts it to a private temp folder. Image previews are decrypted in memory only.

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
| Measured | 2.7 to 3.6 GB/s for a 1 GiB file over loopback |

## Networking

| Piece | Choice |
|---|---|
| Transport | Direct TCP between peers, one connection per transfer. No server |
| Protocol | "BEAM01": the sender sends a JSON offer, the receiver accepts, declines or returns an error with a reason, then the encrypted frames follow |
| Approval | Nothing is sent until the receiver clicks Accept. The request times out after 120 seconds |
| Discovery | A JSON beacon on UDP port 47999 every second. It goes out by multicast to 239.255.42.99, subnet broadcast, unicast to known contacts and typed-in IPs, and a unicast sweep of the local subnet every 10 seconds |
| Socket setup | socket2 0.6 for SO_REUSEPORT and multicast options. if-addrs to list network interfaces |
| Serialization | serde and serde_json for offers, beacons and saved state |

## Security shortcuts taken for speed

- Peers are not authenticated. An eavesdropper sees only ciphertext, but an active attacker on the LAN could pose as another device.
- Keys are 128-bit, not 256-bit.
- Received file names are visible on disk. The contents are not.

## Build settings

- Release builds use thin LTO and one codegen unit.
- Tests build at `opt-level = 3`, so transfer tests run at full speed.
