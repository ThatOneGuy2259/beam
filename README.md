# Beam

Rust desktop app (egui) and command-line client for sending messages and files to other Beam devices on the local network, or on other networks through an optional discovery server. Each person gets their own conversation. The receiver must accept each transfer first, like AirDrop, except messages and media from verified contacts. Devices authenticate each other, and data is encrypted in transit and at rest.

## Run

```sh
cargo run --release -p beam-gui            # the app
cargo run --release -p beam-cli -- peers   # the command-line client, `beam`
```

Each computer is one profile with a stable identity, so contacts and history survive restarts. To test with two instances on one machine, start a second profile:

```sh
./target/release/beam-gui &
./target/release/beam-gui --profile test &
```

`--profile NAME` (or `BEAM_PROFILE=NAME`) is the only runtime flag of the app. Each profile has its own identity, master key, history and received files. The app and the CLI share profiles, but a profile can be open in only one Beam process at a time, because it is one identity on the network. A second app window or `beam` command on the same profile exits with an error saying so. Use another `--profile` to run both at once.

## Upgrading from BEAM01

This version speaks the BEAM02 protocol only ([docs/PROTOCOL.md](docs/PROTOCOL.md), version 2). Older Beam builds can't connect to it, and it ignores their beacons, so everyone needs to update.

On first start, the app or the CLI gives the profile a new device identity (a static key) and a new device ID derived from it. Your name, typed-in IPs, chat history and received files are kept. Contacts from before the upgrade can't be authenticated, so they stay as read-only conversations marked "Needs re-pairing", and their old addresses are dropped. When a contact's updated Beam is running, it shows up as a new device; the first successful transfer saves it as a contact again. Beam never links the old conversation to the new device by name or address.

## Using it

- People list on the right: saved contacts plus anyone running Beam nearby. A green dot means online, gray means offline. Devices you haven't exchanged anything with yet are marked "new device". "Remove" deletes the contact, your 1:1 chat history and the files they sent you in it. Rooms they're in, and what they sent there, stay.
- "Find people over the internet", under the People list, also finds devices through a discovery server (see "Discovery server" below). It's off by default and fills in `https://beam-discovery.mmccann.dev`. While it's on, this device's name, key and public IP address are on the server's list, where anyone can read them. Devices found that way show "online over the internet". While it's on, the app also asks your router to forward a port to Beam (NAT-PMP, then UPnP), and says whether that worked. When a device found that way can't be reached on its listed port, the app opens a direct path through both routers instead (hole punching, below).
- Trust on first use: the first successful transfer with a device saves (pins) its key. From then on, only that key can use the contact. The approval prompt says "Known (TOFU)" for a pinned contact and "New device" otherwise. If a different key uses the name of a saved contact, it gets its own row with a short key tag and a warning: it could be the same person's device with a changed key, or a different device.
- Verification: pair with a code. On both devices, open the other's conversation and click "Verify". On one, click "Show your code"; on the other, type it under "Type their code". Both devices then save each other as verified contacts. A code lasts 2 minutes and allows 3 tries; a wrong code saves nothing. Pairing works with "Only accept from contacts" on, and with a device found through the discovery server, over a punched path.
- Messages from a verified contact arrive without asking, and so do its images, video and audio up to 500 MB (png, jpg, gif, webp, bmp, tiff, mp4, mov, m4v, webm, mkv, mp3, m4a, wav, aac, ogg, flac). Other files, and bigger media, still ask. Room offers follow the room's own rules.
- "Only accept from contacts" in the top bar refuses requests from devices that aren't saved contacts, before any prompt. Contacts needing re-pairing don't count. The sender sees "their device only accepts known contacts".
- Conversation in the middle: messages and files as chat bubbles, with All, Messages and Files filters, and a button that opens the received-files folder in Finder.
- Send text with Send or Cmd+Enter. Send files with "Send file…" or by dropping them on the window.
- Group rooms: "New room…" at the top of People. Name the room and tick its members from your contacts and the devices online now (up to 31 others). Rooms are listed in People above the people. A message or file sent to a room goes to each member as its own transfer. Under each one you send, it says how many got it ("Delivered to 3 of 5"), and "Who got it" lists each member: delivered, declined, failed, or "missed: offline" if they weren't online when you sent. Missed members aren't retried.
- Being added to a room: the first thing sent to you from a room you aren't in asks "Ana added you to Design team". "Join and accept" joins and takes the message; "Decline" doesn't join. Once you're in, messages from members arrive without asking. Files still ask, unless you tick "Accept files without asking" in the room. Each bubble in a room shows who sent it. Member lists from different people are combined: nobody is dropped.
- "Leave room" deletes the room and its history on this device, and declines anything sent to it from now on. The other members aren't told yet, so they may keep trying to send to you.
- Images (PNG, JPEG, GIF, WebP, BMP, TIFF up to 100 MB) show a fixed-size preview. Clicking it opens the full image. Received images are decrypted in memory for the preview. Other received files show "Open", and every received file has "Save decrypted copy…".
- If someone doesn't appear, type their IP under "Add by IP". That only asks the address to announce itself; you still talk to whichever key answers, and it is pinned like any other new device.

## Command line

The `beam` binary speaks the same protocol as the app, so each can send to the other.

```sh
beam peers                                   # list Beam devices on the LAN (listens for 3 s, --wait SECS)
beam send "Ana's MacBook" report.pdf         # send a file to a name or ID from `beam peers`
beam send 192.168.1.20 --text "lunch?"       # or to an IP address, or IP:PORT
beam receive                                 # wait for offers and ask before accepting each one
beam receive --accept-from "Ana's MacBook"   # accept everything from Ana's saved key without asking
beam receive --accept-room "Design team"     # also accept files from that room's members without asking
beam rooms                                   # list group rooms and their members
beam send --room "Design team" report.pdf    # offer a file (or --text) to every member of a room
beam verify "Ana's MacBook"                  # compare safety numbers and mark Ana verified
beam pair show                               # show a pairing code and wait for a device to type it
beam pair with "Ana's MacBook"               # pair with a device showing a code (asks for it, or --code)
beam contacts-only on                        # refuse offers from devices that aren't contacts (on|off; no argument shows it)
beam decrypt report.pdf.beam ~/Desktop       # decrypt a stored file (to a folder or a file name)
beam --profile test peers                    # every command takes --profile, like the app
beam --server receive                        # also list this device on the discovery server
beam --server peers                          # also list devices found on the discovery server
beam --server=https://example.com peers      # use another discovery server
```

- `send` waits for the receiver to accept, shows progress for files, and exits non-zero if they decline or the transfer fails.
- `send --room` offers it to every other member of the room at once, each as its own transfer, and prints one line per member: delivered, declined, failed, or `missed: offline` for a member it can't reach. It waits up to `--wait` seconds (default 5) to hear the members first. Exit status: 0 if at least one member received it, 1 if nobody did (or it couldn't start), 2 for a usage error. `--room` takes a room name or ID from `beam rooms`.
- `rooms` lists the profile's group rooms, with each member's name, ID and whether they're a contact. Rooms are created in the app (creating and leaving rooms from the CLI isn't built yet); they show up here because the app and the CLI share the profile.
- `receive` shows the room and the sender for room messages and files, e.g. `Message from Ana in Design team: ...`. As in the app, the first offer from a room you aren't in asks whether to join; text from a room's members is accepted without asking; files ask, unless the room is set to accept them in the app or you pass `--accept-room`. Offers to a room you left are declined.
- `--accept-room` takes a room name or ID from `beam rooms`, and can be repeated. Membership is by this profile's copy of the room, matched by key: a device the room doesn't list is still asked, even if it uses a member's name. Like `--accept-from`, it refuses to start for a room this profile isn't in.
- `receive` prints messages, and stores files encrypted in the profile like the app does, printing where. Get the plaintext with `beam decrypt`. It runs until Ctrl-C. Offers it doesn't accept automatically are asked on the terminal; with no terminal (a script), they are declined. Answers piped to stdin are used in order.
- `--accept-from` takes a saved contact's name, ID or last IP address, and must match exactly one contact. Only that contact's key is trusted: another device using the same name is still asked, with a warning. It refuses to start for a name that isn't a saved contact; send to the device once, or `beam verify` it, first.
- `send` and `verify` only send to a device whose key they know: a saved contact, or a device whose beacon they hear. A bare IP:PORT that never sends a beacon isn't enough, unless it is a saved contact's last address. `peers` shows each device as `new`, `contact` or `verified`, and warns when a new device uses a contact's name.
- `pair show` prints the code and waits up to 2 minutes; `pair with` asks for the code on the terminal (or takes `--code`). Either way, both devices end up verified, and `pair with` saves the address it reached. Over a punched path it saves no address, because it only saw the other router's outgoing port. With `--server`, `pair show` is listed on the discovery server and `pair with` can punch through to a device on another network. While `pair show --server` shows its code, it answers punch requests from any device, even with `contacts-only` on. Transfers over such a path are still refused from devices that aren't contacts.
- `verify` prints the safety number and asks whether the other device shows the same one. Piped answers work too.
- `decrypt` won't overwrite an existing file without `--force`.
- The CLI records what it sends and receives in the profile's history, so it shows up in the app.
- While `peers` or `send` runs, the device shows as online to others. Anything sent to it then is turned away with "Beam isn't receiving on that device right now".
- `--server` finds devices across the internet through a discovery server, as well as on the LAN. Plain `--server` uses `https://beam-discovery.mmccann.dev`. Without the flag, the CLI never contacts a server.
- With `--server`, `receive` registers the device every 20 seconds, so its name, public key and public IP address are on the server's list, where anyone can read them. `peers`, `send` and `verify` only read the list. A device heard on the LAN keeps its LAN address. A key from the server is checked the same way as a key from a beacon: the transfer's handshake proves it.
- With `--server`, `receive` also asks the router to forward a port to it, with NAT-PMP and then UPnP, and registers that port. It removes the forward when it exits, or the router drops it within 10 minutes after a crash. It prints whether the forward worked, and warns when your provider shares one public address between customers, which makes the forward useless.
- When a device found through the server doesn't answer on its listed port, `send` opens a direct path through both routers (hole punching) and sends over it. With `--server`, `receive` answers those requests, refusing devices that aren't saved contacts when `contacts-only` is on.

## Hole punching

When neither the LAN nor a forwarded port reaches a device, Beam opens a direct UDP path between the two devices, and the transfer runs over QUIC on it. Both devices must be on the discovery server: in the app with "Find people over the internet" on, on the command line with `receive --server` on the receiving side.

1. Each device opens a UDP socket and asks Cloudflare's public STUN servers (`stun.cloudflare.com` and `turn.cloudflare.com`, or Google's `stun.l.google.com` if Cloudflare doesn't answer) for the public address of that socket.
2. They swap those addresses through the discovery server inside an encrypted Noise handshake. The server relays ciphertext only, and doesn't learn who is asking.
3. Both send small authenticated probe packets to each other until one gets through, which opens both routers.
4. The sender connects with QUIC on the same socket. The transfer inside is the same Noise-authenticated, AEGIS-encrypted exchange as over TCP. QUIC's own certificate isn't checked: Noise proves who is on the other end.

The sender gives up after 20 seconds with a reason: the other device didn't answer, it only accepts saved contacts, UDP is blocked, or both routers change ports per connection, which no punch can get through. There's no relay, so data never goes through a server. Cloudflare's STUN servers see each attempt's public address and port. The details are in [docs/PROTOCOL.md](docs/PROTOCOL.md), sections 3.7 to 3.9 and 4.11, and the design notes in [docs/design/hole-punching.md](docs/design/hole-punching.md).

## Discovery server

`beam-server` lets devices on different networks find each other. A device registers its ID, public key, name and transfer port. The server records the public IP address the registration came from, and anyone can list the devices registered in the last 60 seconds. It also relays the encrypted messages that set up hole punching, and keeps each for 30 seconds. Messages and files never pass through the server.

The app uses the server when "Find people over the internet" is on, and the CLI with `--server`. Both are off by default.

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

Registrations carry the device's public key, and the server checks that the ID belongs to it. They aren't signed, so anyone who can reach the server can re-register another device's ID and key with their own address. That can block transfers to the device but can't impersonate it, because the transfer's handshake needs the device's secret key. The device list is public: anyone can read every registered device's name, key and IP address.

## Where data lives

| What | Where | Protection |
|---|---|---|
| Master key | macOS Keychain, service "Beam master key", account `profile:<name>` | Keychain. Beam writes the key to the `security` tool on stdin, so it never appears in a command line. Falls back to a 0600 `master.key` file in the profile folder if storing it with `security` fails or the tool is missing. If the Keychain can't be read, for example because it is locked in an SSH session, Beam opens the profile only if `master.key` decrypts it, and otherwise exits with an error. It never makes a new key in that case. If the Keychain and `master.key` hold different keys, Beam uses the one that decrypts `state.bin` |
| Identity (static secret key), contacts and their pinned keys, group rooms, chat history | `~/Library/Application Support/Beam/<profile>/state.bin` | AEGIS-128L under the master key |
| Profile lock | `~/Library/Application Support/Beam/<profile>/lock` | Held by the Beam process that has the profile open |
| Received files | `~/Library/Application Support/Beam/<profile>/files/`, as `<name>.beam`, or `<name> (1).beam` if that exists. A long name is shortened to fit 255 bytes | Stored exactly as received: LZ4-compressed, AEGIS-encrypted chunks. The transfer key is wrapped with the master key in the file header |

Received files are kept out of `~/Downloads` on purpose. macOS can block unsigned apps from Downloads, and that showed up as "File exists" errors on the receiving Mac. Storing a received file costs nothing beyond writing it, because nothing is re-encrypted. The file also stays compressed on disk. "Open" decrypts to a private temp folder and opens that copy.

On Linux the paths are the same, under `~/Library/Application Support/Beam` in your home folder. Linux has no `security` tool, so the master key is the `master.key` file next to `state.bin`. The key sits next to the data it encrypts, so on Linux encryption at rest doesn't protect against someone who copies the disk. "Open", opening a full image and the received-files folder button run the macOS `open` command, so they don't work on Linux.

## How it works

The wire format is specified in [docs/PROTOCOL.md](docs/PROTOCOL.md). This table gives the reasons for the main choices.

| Piece | Choice | Why |
|---|---|---|
| Discovery | JSON beacon on UDP 47999 every second with the device's name, port and static public key: multicast on every interface, subnet broadcast, unicast to known contacts and typed-in IPs, and every 10 s a unicast sweep of the local subnet (only /22 or smaller) | Many Wi-Fi networks drop multicast and broadcast between clients. Unicast gets through, and a device that hears a beacon answers at once, so one direction getting through is enough. A beacon is only a hint: it never changes a saved contact |
| Transport | Direct TCP between peers, one connection per transfer. When TCP can't reach the peer, QUIC on a hole-punched UDP path | No relay: data never passes through a server |
| Authentication | Noise `IK` handshake (X25519, ChaCha20-Poly1305, BLAKE2s) between the two devices' static keys. The offer (name, file name, size) travels encrypted inside the first message | Proves both identities and hides metadata, with no extra round trip before data flows |
| Transfer key | A fresh random 128-bit AEGIS key per transfer, sent inside the Noise session | The bulk data path is unchanged |
| Cipher | AEGIS-128L, 128-bit key | Fastest AEAD on CPUs with AES instructions, several times faster than AES-GCM |
| Compression | LZ4 block per chunk. Chunks that save less than about 3% are sent raw | Fastest common codec. Already-compressed files skip compression |
| Chunking | 4 MiB chunks, each compressed and encrypted on its own with its index as the nonce | Chunks run in parallel on all cores with rayon while another thread handles the socket |

If the receiver accepts but can't create the file, it answers with the reason instead of dropping the connection, and the sender shows that reason. Declines and these error replies come before the receiver has proved its identity, so anyone on the network could forge one: the sender shows them as unconfirmed. Delivery is only shown after the receiver's authenticated acknowledgement.

Each frame is a 16-byte header (chunk index, plaintext length, body length plus LZ4 flag), then the ciphertext and a 16-byte tag. The header is authenticated as associated data. The receiver rejects out-of-order, tampered, truncated or oversized streams and deletes the partial file.

### Relayed room files

`beam-proto` also has the protocol for sending a file to a room so that it leaves the sender about once, not once per member (PROTOCOL.md section 4.12). The app and the CLI don't use it yet: room files still go to each member as their own transfer.

- The sender encrypts the file once under a random file key and hashes every frame. For each member it wraps the file key, with a commitment to the hash list, under a key only the sender and that member can derive.
- The sender hands each member its wrap and the hash list, and pushes an even share of the chunks. Members fetch the other shares from each other, and from the sender only what nobody else has.
- Every frame is checked against its hash before it's stored, so a member who changes a chunk is caught. The chunk is fetched again from someone else.
- Members keep the frames as received, plus every member's wrap. A member who was offline gets the file later from any member who has it, even when the sender is gone.

Benchmark (`bench_room_1gib`, below): 1 GiB, half text and half random, which is 0.50 GiB of frames after compression, sent to 4 members on one machine over loopback.

| | Phase 1 (a transfer per member) | Relay |
|---|---|---|
| Sender uploads | 2.01 GiB | 0.53 to 0.56 GiB |
| Each member uploads | 0 | 0.35 to 0.38 GiB |
| Time on loopback | 1.9 to 2.9 s | 1.6 to 1.7 s, including 0.33 to 0.36 s to encrypt once |
| Lower bound at 1 Gbit/s per device | 17.2 s | 4.6 to 4.8 s |

With 2 members, the sender uploads 1.00 GiB in phase 1 and 0.50 GiB with the relay, a lower bound of 8.6 s against 4.3 s. Loopback has no link limit, so the times on loopback mostly measure CPU. The 1 Gbit/s lower bound is the busiest device's upload (or one member's download, if larger) divided by the link speed. It is computed from the measured bytes, not measured on a real network. No benchmark has been run across real machines yet.

## Code layout

A Cargo workspace:

| Crate | What it holds |
|---|---|
| `crates/beam-proto` | The protocol: device identity, LAN discovery, the Noise handshake, pairing, the chunk codec, relayed room files and the at-rest container. Also the discovery-server client, port mapping, STUN, hole punching and QUIC. No UI dependencies |
| `crates/beam-store` | Profiles on disk: identity, pinned contacts, group rooms, history, schema migration, the master key and the profile lock |
| `crates/beam-gui` | The egui app (binary `beam-gui`) |
| `crates/beam-cli` | The command-line client (binary `beam`) |
| `crates/beam-server` | The discovery server (binary `beam-server`) |

## Security limits

- First contact is trust on first use. Someone on your network can broadcast a fake beacon, and if you pick that device for your first send, your offer goes to them. After the first successful transfer, a pinned contact can't be impersonated. To be sure about a first contact, pair with a code (or, between two command lines, compare safety numbers) before sending anything sensitive.
- Names are whatever each device says. Beacons show names and public keys to anyone on the network.
- An observer still sees who talks to whom, when, and roughly how much. An attacker on the network can block transfers or forge an unconfirmed decline.
- If someone later steals a receiver's identity key, they can decrypt offers (not payloads) recorded from earlier first messages.
- 128-bit transfer keys instead of 256-bit, for speed.
- Received file names are visible on disk (`report.pdf.beam`). The contents are not.

## Tests

```sh
cargo test --release
```

- Identity and handshake (`beam-proto`): key and fingerprint vectors, strict key encoding, a full Noise exchange, and rejection of a wrong receiver key, wrong prologue, low-order keys, tampering, swapped sessions and malformed frames.
- Pairing (`beam-proto`): the right code pairs both sides and is used up; a wrong code fails on both sides and costs one attempt; the attempt cap holds even for the right code; no code, an expired code, a busy code and cancellation are refused; a disconnect before confirmation pairs nobody; a relay running separate Noise sessions with each side fails confirmation even with the right code; replayed bytes fail; role swaps, small-order and mixed-torsion SPAKE2 points are rejected; a device can't pair with itself. One listener handles a pairing and then an ordinary transfer.
- Codec (`beam-proto`): round trip, and rejection of tampered or replayed chunks.
- Relayed room files (`beam-proto`): a sender and four members over loopback. The sender uploads the file exactly once, every member relays, each member receives each chunk once, and all four decrypt byte-identical files. A member that was offline gets the file from the others after the sender has gone. A member that tampers with the chunks it serves is caught by the hash, and the chunk is fetched again from another member. Wraps open only for their member, origin and file; the manifest root covers the name, size, room and every hash; chunks are served only to the file's room members; a store reopens after a crash keeping only whole, verified frames; malformed relay offers are refused; the spec's relay test vectors. A container's frames decrypt in any order, each exactly once.
- Transfer (`beam-proto`): a 17 MB file and a zero-byte file over loopback TCP, stored encrypted, checked for plaintext leaks, then decrypted and compared. Also a declined offer, a receiver that can't save, a refusal with a reason, an impersonated sender, a substituted receiver, a tampering relay, a replayed first message, fallback between addresses, and cleanup after bad key records, truncation and disconnects. Decrypting a stored file onto itself is refused. Room offers round-trip, the largest one fits in message 1, a bad room is refused before a prompt, and a 1:1 offer is unchanged by rooms. The handshake, identity, frames and room offer are checked against the spec's test vectors.
- Profiles (`beam-store`): migration of a BEAM01 profile with history and files, a stable identity across reopens, refusal of malformed or newer state and of a second open, the pin and address rules, verification that survives a reopen and is refused for a changed key, the contacts-only policy for unknown, archived, known and verified devices, pairing records, and `--profile` names. Rooms and their history survive a reopen, member lists merge, leaving a room declines it from then on, removing a contact keeps their rooms, deliveries cut off by a crash show as failed at startup, and a schema 2 profile loads without losing anything.
- Discovery (`beam-proto`): beacon validation, including spoofed IDs and v1 beacons, and the bounded peer table.
- Hole punching (`beam-proto`): two devices behind an in-process discovery server and fake STUN servers send a file and pair with a code over a punched path. A stranger is refused when only contacts are allowed, nobody answering fails within the time limit, forged and replayed requests get no answer, probes only count for their own direction and request, and devices behind one NAT try each other's private address first.
- STUN (`beam-proto`): requests and responses round-trip, other responses are rejected, and a query reports whether the NAT keeps one port, falls back to the third server, and says "UDP is blocked" when nobody answers.
- QUIC (`beam-proto`): a stream carries bytes both ways, a read times out, and a stranger who connects first is ignored.
- Port mapping (`beam-proto`): against a fake NAT-PMP router, a port is mapped and removed, router errors are reported, the mapper removes its mapping when stopped or dropped, and the result names the method and spots a public address shared with other customers.
- Discovery server (`beam-server`): a registration is listed with the address from `CF-Connecting-IP`, replaced by the next one and dropped after it expires. Malformed registrations, unknown routes and oversized bodies are refused. A punch request reaches only a device that answers punches, only the token's holder can answer it, once, requests expire, and at most 8 requests can wait for one device or come from one address. One address can register at most 32 devices, a request whose body never arrives doesn't stop the server answering others, and the server closes a connection that stops sending. Every response says not to cache it.
- UI (`beam-gui`): two app instances, each with its own identity and profile, run headlessly in one process. They find each other, then send a message, a file and an image through the real buttons. The first prompt must say "New device" and the next "Known (TOFU)", and both sides must pin each other only after delivery. The two then pair with a code and both sides end up verified. A text file from the verified contact still prompts, as "Verified contact", while an image and a message arrive without a prompt. A second test pairs two instances through the UI: a wrong code costs one attempt and saves nothing, the right one verifies both sides with contacts-only on, and the next message arrives without a prompt. With contacts-only on, a stranger's waiting request is withdrawn, a new stranger is refused without a prompt, and the verified contact still gets through. Both sides must produce the image preview. The test also checks the Files filter, that history and files are encrypted on disk, that a same-name device with another key gets a warned row, that a spoofed beacon can't redirect sends or change saved contacts, and that Remove deletes the conversation. A third test runs three instances in a room: one creates it through the dialog, the others join at the first message, files still ask, a member who leaves loses the room and its files and declines later offers, and a member who was never online shows as missed. A fourth points an instance at an in-process discovery server: it registers, shows a device only the server knows as found over the internet, and drops the list when switched off. The top bar must fit a narrow window.
- CLI (`beam-cli`): `--accept-from` resolves to exactly one pinned contact's key, and a room name matches one room regardless of case, while an ambiguous or unknown name is refused and an ID always works.
- CLI and app (`beam-cli`): the real `beam` binary and a headless app instance, each with its own identity. `--accept-from` must first refuse the app, which isn't a contact. `beam verify` must show the safety number computed from both keys and mark the app verified; then `--accept-from` trusts it. The app sends a message and a dropped file to `beam receive`; `beam send` sends a message by ID and a file by name to the app, whose prompt must say "Known (TOFU)". Both files are decrypted and compared (one with `beam decrypt`), the CLI's history must list all four, and `beam contacts-only` must show and change the setting. A second test pairs the binary and the app both ways (`beam pair with` typing the app's code at its prompt, and the app typing the code `beam pair show` prints) and checks that a wrong code fails and saves nothing. A third test shares a room: the app creates it and the CLI joins at its prompt, messages go both ways, `send --room` fails when the app declines a file and succeeds when it accepts, and `--accept-room` takes the app's file without asking. The CLI runs with its profile in a temporary HOME, so the test doesn't touch the Keychain.
- CLI and discovery server (`beam-cli`): the real `beam` binary against an in-process server. `receive --server` registers its name, key, address and port, and exits on Ctrl-C. `peers` and `send` reach a device only the server lists, a device heard on the LAN keeps its LAN address, and an unreachable server only prints a warning. When the listed port is closed, `send` and `pair with` punch through. `receive --server` answers punch requests, and `pair show --server` with contacts-only on lets a stranger on another network pair.

Opt-in:

```sh
cargo test --release bench_1gb -- --ignored --nocapture                     # 1 GiB end-to-end throughput
BEAM_BENCH_MEMBERS=4 cargo test --release bench_room_1gib -- --ignored --nocapture  # 1 GiB to a room: phase 1 against the relay (needs about 3.5 GB free)
BEAM_REMOTE=ip:port BEAM_REMOTE_KEY=<64 hex> cargo test --release remote_send -- --ignored --nocapture  # real message to another machine
cargo test -p beam-proto live_stun -- --ignored --nocapture                  # ask the real STUN servers
```

`remote_send` needs the receiver's static public key, taken from a trusted source such as the other machine's screen, never from discovery.
