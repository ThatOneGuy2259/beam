# Beam

Rust desktop app (egui) and command-line client for sending messages and files to other Beam devices on the local network. Each person gets their own conversation. The receiver must accept every transfer first, like AirDrop. Data is encrypted in transit and at rest.

## Run

```sh
cargo run --release -p beam-gui            # the app
cargo run --release -p beam-cli -- peers   # the command-line client, `beam`
```

Each Mac is one profile with a stable identity, so contacts and history survive restarts. To test with two instances on one machine, start a second profile:

```sh
./target/release/beam-gui &
./target/release/beam-gui --profile test &
```

`--profile NAME` (or `BEAM_PROFILE=NAME`) is the only runtime flag of the app. Each profile has its own identity, master key, history and received files. The app and the CLI share profiles, but a profile can be open in only one Beam process at a time, because it is one identity on the network. A second app window or `beam` command on the same profile exits with an error saying so. Use another `--profile` to run both at once.

## Using it

- People list on the right: saved contacts plus anyone running Beam nearby. A green dot means online, gray means offline. "Remove" deletes the contact, the chat history and the files they sent you.
- Conversation in the middle: messages and files as chat bubbles, with All, Messages and Files filters, and a button that opens the received-files folder in Finder.
- Send text with Send or Cmd+Enter. Send files with "Send file…" or by dropping them on the window.
- Images (PNG, JPEG, GIF, WebP, BMP, TIFF up to 100 MB) show a fixed-size preview. Clicking it opens the full image. Received images are decrypted in memory for the preview. Other received files show "Open", and every received file has "Save decrypted copy…".
- If someone doesn't appear, type their IP under "Add by IP".

## Command line

The `beam` binary speaks the same protocol as the app, so each can send to the other.

```sh
beam peers                                   # list Beam devices on the LAN (listens for 3 s, --wait SECS)
beam send "Ana's MacBook" report.pdf         # send a file to a name or ID from `beam peers`
beam send 192.168.1.20 --text "lunch?"       # or to an IP address, or IP:PORT
beam receive                                 # wait for offers and ask before accepting each one
beam receive --accept-from "Ana's MacBook"   # accept everything from Ana without asking
beam decrypt report.pdf.beam ~/Desktop       # decrypt a stored file (to a folder or a file name)
beam --profile test peers                    # every command takes --profile, like the app
beam --server receive                        # also list this device on the discovery server
beam --server peers                          # also list devices found on the discovery server
beam --server=https://example.com peers      # use another discovery server
```

- `send` waits for the receiver to accept, shows progress for files, and exits non-zero if they decline or the transfer fails.
- `receive` prints messages, and stores files encrypted in the profile like the app does, printing where. Get the plaintext with `beam decrypt`. It runs until Ctrl-C. Offers it doesn't accept automatically are asked on the terminal; with no terminal (a script), they are declined. Answers piped to stdin are used in order.
- `--accept-from` matches a peer's name or ID. Until peers are authenticated (issue #2), anyone on the network can claim any name or ID, so only use it on a network you trust.
- `decrypt` won't overwrite an existing file without `--force`.
- The CLI records what it sends and receives in the profile's history, so it shows up in the app.
- While `peers` or `send` runs, the device shows as online to others. Anything sent to it then is turned away with "Beam isn't receiving on that device right now".
- `--server` finds devices across the internet through a discovery server, as well as on the LAN. Plain `--server` uses `https://beam-discovery.mmccann.dev`. Without the flag, the CLI never contacts a server.
- With `--server`, `receive` registers the device every 20 seconds, so its name and public IP address are on the server's list, where anyone can read them. `peers` and `send` only read the list. A device heard on the LAN keeps its LAN address.
- A device found through the server can only be reached if its port is open to the internet. Automatic port mapping isn't built yet, so for now that means a public address or a port forwarded by hand.

## Discovery server

`beam-server` lets devices on different networks find each other. A device registers its ID, name and transfer port. The server records the public IP address the registration came from, and anyone can list the devices registered in the last 60 seconds. Messages and files never pass through the server.

The CLI uses the server with `--server`. The app doesn't use it yet.

```sh
cargo build --release -p beam-server
./target/release/beam-server                         # listens on 127.0.0.1:47998
./target/release/beam-server --listen 127.0.0.1:9000 # another port
```

To publish it through a Cloudflare tunnel, point the tunnel at the server's HTTP port:

```yaml
ingress:
  - hostname: beam-discovery.example.com
    service: http://localhost:47998
  - service: http_status:404
```

Keep the server on `127.0.0.1`. Through the tunnel, every request reaches the server from cloudflared, and the server takes the device's real address from Cloudflare's `CF-Connecting-IP` header. It honours that header only on connections from this machine, so nobody can set a false address by connecting to the server directly.

Registrations are held in memory, so a restart clears them. Devices re-register every 20 seconds, so the list fills again within that time.

Registrations are not authenticated yet, and the device list is public. Anyone who can reach the server can register under any ID, or read every registered device's name and IP address. Issue #2 adds identity keys.

## Where data lives

| What | Where | Protection |
|---|---|---|
| Master key | macOS Keychain, service "Beam master key", account `profile:<name>` | Keychain. Falls back to a 0600 key file if the Keychain is unavailable |
| Identity, contacts, chat history | `~/Library/Application Support/Beam/<profile>/state.bin` | AEGIS-128L under the master key |
| Profile lock | `~/Library/Application Support/Beam/<profile>/lock` | Held by the Beam process that has the profile open |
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

## Code layout

A Cargo workspace:

| Crate | What it holds |
|---|---|
| `crates/beam-proto` | The protocol: discovery, the handshake, key derivation, the chunk codec, and the at-rest container. No UI dependencies |
| `crates/beam-store` | Profiles on disk: identity, contacts, history, the master key and the profile lock |
| `crates/beam-gui` | The egui app (binary `beam-gui`) |
| `crates/beam-cli` | The command-line client (binary `beam`) |
| `crates/beam-server` | The discovery server (binary `beam-server`) |

## Security shortcuts taken for speed

- No peer authentication. An eavesdropper sees only ciphertext, but someone actively intercepting on the LAN could pose as the other device.
- 128-bit keys instead of 256-bit.
- Received file names are visible on disk (`report.pdf.beam`). The contents are not.

## Tests

```sh
cargo test --release
```

- Codec (`beam-proto`): round trip, and rejection of tampered or replayed chunks.
- Transfer (`beam-proto`): a 17 MB file over loopback TCP, stored encrypted, checked for plaintext leaks, then decrypted and compared. Also a declined offer, a receiver that can't save, which must report its reason to the sender, and a refusal with a reason. Decrypting a stored file onto itself is refused.
- Profiles (`beam-store`): a profile can't be opened twice at once, and `--profile` names are checked.
- UI (`beam-gui`): two app instances run headlessly in one process. They find each other, then send a message, a file and an image through the real buttons (approval prompt included). Both sides must produce the image preview. The test also checks the Files filter, that history and files are encrypted on disk, and that Remove deletes the conversation.
- CLI and app (`beam-cli`): the real `beam` binary and a headless app instance send to each other in both directions: a message and a dropped file from the app to `beam receive`, then a message by ID and a file by name from `beam send` to the app. Both files are decrypted and compared (one with `beam decrypt`), and the CLI's history must list all four. The CLI runs with its profile in a temporary HOME, so the test doesn't touch the Keychain.

Opt-in:

```sh
cargo test --release bench_1gb -- --ignored --nocapture                     # 1 GiB end-to-end throughput
BEAM_REMOTE=ip:port cargo test --release remote_send -- --ignored --nocapture  # real message to another machine
```
