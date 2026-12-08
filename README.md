# Beam

Rust desktop app (egui) for sending messages and files to other Beam devices on the local network. Each person gets their own conversation. The receiver must accept every transfer first, like AirDrop. Data is encrypted in transit and at rest.

## Run

```sh
cargo run --release
```

Each Mac is one profile with a stable identity, so contacts and history survive restarts. To test with two instances on one machine, start a second profile:

```sh
./target/release/beam &
./target/release/beam --profile test &
```

`--profile NAME` (or `BEAM_PROFILE=NAME`) is the only runtime flag. Each profile has its own identity, master key, history and received files.

## Using it

- People list on the right: saved contacts plus anyone running Beam nearby. A green dot means online, gray means offline. "Remove" deletes the contact, the chat history and the files they sent you.
- Conversation in the middle: messages and files as chat bubbles, with All, Messages and Files filters, and a button that opens the received-files folder in Finder.
- Send text with Send or Cmd+Enter. Send files with "Send file…" or by dropping them on the window.
- Images (PNG, JPEG, GIF, WebP, BMP, TIFF up to 100 MB) show a fixed-size preview. Clicking it opens the full image. Received images are decrypted in memory for the preview. Other received files show "Open", and every received file has "Save decrypted copy…".
- If someone doesn't appear, type their IP under "Add by IP".

## Where data lives

| What | Where | Protection |
|---|---|---|
| Master key | macOS Keychain, service "Beam master key", account `profile:<name>` | Keychain. Falls back to a 0600 key file if the Keychain is unavailable |
| Identity, contacts, chat history | `~/Library/Application Support/Beam/<profile>/state.bin` | AEGIS-128L under the master key |
| Received files | `~/Library/Application Support/Beam/<profile>/files/`, as `<name>.beam` | Stored exactly as received: LZ4-compressed, AEGIS-encrypted chunks. The transfer key is wrapped with the master key in the file header |

Received files are kept out of `~/Downloads` on purpose. macOS can block unsigned apps from Downloads, and that showed up as "File exists" errors on the receiving Mac. Storing a received file costs nothing beyond writing it, because nothing is re-encrypted. The file also stays compressed on disk. "Open" decrypts to a private temp folder and opens that copy.

## How it works

The wire format is specified in [docs/PROTOCOL.md](docs/PROTOCOL.md). This table gives the reasons for the main choices.

| Piece | Choice | Why |
|---|---|---|
| Discovery | JSON beacon on UDP 47999 every second: multicast on every interface, subnet broadcast, unicast to known contacts and typed-in IPs, and every 10 s a unicast sweep of the local subnet (only /22 or smaller) | Many Wi-Fi networks drop multicast and broadcast between clients. Unicast gets through, and a device that hears a beacon answers at once, so one direction getting through is enough |
| Transport | Direct TCP between peers, one connection per transfer | No server |
| Key exchange | Ephemeral X25519 per transfer, key derived with BLAKE3 | One round trip, fresh key every time |
| Cipher | AEGIS-128L, 128-bit key | Fastest AEAD on CPUs with AES instructions, several times faster than AES-GCM |
| Compression | LZ4 block per chunk. Chunks that save less than about 3% are sent raw | Fastest common codec. Already-compressed files skip compression |
| Chunking | 4 MiB chunks, each compressed and encrypted on its own with its index as the nonce | Chunks run in parallel on all cores with rayon while another thread handles the socket |

If the receiver accepts but can't create the file, it answers with the reason instead of dropping the connection, and the sender shows that reason.

Each frame is a 16-byte header (chunk index, plaintext length, body length plus LZ4 flag), then the ciphertext and a 16-byte tag. The header is authenticated as associated data. The receiver rejects out-of-order, tampered, truncated or oversized streams and deletes the partial file.

## Security shortcuts taken for speed

- No peer authentication. An eavesdropper sees only ciphertext, but someone actively intercepting on the LAN could pose as the other device.
- 128-bit keys instead of 256-bit.
- Received file names are visible on disk (`report.pdf.beam`). The contents are not.

## Tests

```sh
cargo test --release
```

- Codec: round trip, and rejection of tampered or replayed chunks.
- Transfer: a 17 MB file over loopback TCP, stored encrypted, checked for plaintext leaks, then decrypted and compared. Also a declined offer, and a receiver that can't save, which must report its reason to the sender.
- UI: two app instances run headlessly in one process. They find each other, then send a message, a file and an image through the real buttons (approval prompt included). Both sides must produce the image preview. The test also checks the Files filter, that history and files are encrypted on disk, and that Remove deletes the conversation.

Opt-in:

```sh
cargo test --release bench_1gb -- --ignored --nocapture                     # 1 GiB end-to-end throughput
BEAM_REMOTE=ip:port cargo test --release remote_send -- --ignored --nocapture  # real message to another machine
```
