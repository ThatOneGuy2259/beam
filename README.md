# Beam

Rust desktop app (egui) for sending messages and files to other Beam devices on the local network. Each person gets their own conversation. The receiver must accept every transfer first, like AirDrop. Devices authenticate each other, and data is encrypted in transit and at rest.

## Run

```sh
cargo run --release
```

Each Mac is one profile with a stable identity, so contacts and history survive restarts. To test with two instances on one machine, start a second profile:

```sh
./target/release/beam &
./target/release/beam --profile test &
```

`--profile NAME` (or `BEAM_PROFILE=NAME`) is the only runtime flag. Each profile has its own identity, master key, history and received files. A profile can only be open in one Beam process at a time.

## Upgrading from BEAM01

This version speaks the BEAM02 protocol only. Older Beam builds can't connect to it, and it ignores their beacons, so everyone needs to update.

On first start, Beam gives the profile a new device identity (a static key) and a new device ID derived from it. Your name, typed-in IPs, chat history and received files are kept. Contacts from before the upgrade can't be authenticated, so they stay as read-only conversations marked "Needs re-pairing", and their old addresses are dropped. When a contact's updated Beam is running, it shows up as a new device; the first successful transfer saves it as a contact again. Beam never links the old conversation to the new device by name or address.

## Using it

- People list on the right: saved contacts plus anyone running Beam nearby. A green dot means online, gray means offline. Devices you haven't exchanged anything with yet are marked "new device". "Remove" deletes the contact, the chat history and the files they sent you.
- Trust on first use: the first successful transfer with a device saves (pins) its key. From then on, only that key can use the contact. The approval prompt says "Known (TOFU)" for a pinned contact and "New device" otherwise. If a different key uses the name of a saved contact, it gets its own row with a short key tag and a warning: it could be the same person's device with a changed key, or a different device.
- Verification: "Compare safety number" in a conversation shows a 16-digit number computed from both devices' keys. Open it on both devices; if the numbers match, click "They match: mark as verified". The contact then shows "Verified" in People, the conversation and the approval prompt. You can compare a nearby device before the first send: confirming saves it as a verified contact. A device with a new key is a different contact and has to be compared again.
- "Only accept from contacts" in the top bar refuses requests from devices that aren't saved contacts, before any prompt. Contacts needing re-pairing don't count. The sender sees "their device only accepts known contacts".
- Conversation in the middle: messages and files as chat bubbles, with All, Messages and Files filters, and a button that opens the received-files folder in Finder.
- Send text with Send or Cmd+Enter. Send files with "Send file…" or by dropping them on the window.
- Images (PNG, JPEG, GIF, WebP, BMP, TIFF up to 100 MB) show a fixed-size preview. Clicking it opens the full image. Received images are decrypted in memory for the preview. Other received files show "Open", and every received file has "Save decrypted copy…".
- If someone doesn't appear, type their IP under "Add by IP". That only asks the address to announce itself; you still talk to whichever key answers, and it is pinned like any other new device.

## Where data lives

| What | Where | Protection |
|---|---|---|
| Master key | macOS Keychain, service "Beam master key", account `profile:<name>` | Keychain. Falls back to a 0600 key file if the Keychain is unavailable |
| Identity (static secret key), contacts and their pinned keys, chat history | `~/Library/Application Support/Beam/<profile>/state.bin` | AEGIS-128L under the master key |
| Received files | `~/Library/Application Support/Beam/<profile>/files/`, as `<name>.beam` | Stored exactly as received: LZ4-compressed, AEGIS-encrypted chunks. The transfer key is wrapped with the master key in the file header |

Received files are kept out of `~/Downloads` on purpose. macOS can block unsigned apps from Downloads, and that showed up as "File exists" errors on the receiving Mac. Storing a received file costs nothing beyond writing it, because nothing is re-encrypted. The file also stays compressed on disk. "Open" decrypts to a private temp folder and opens that copy.

## How it works

| Piece | Choice | Why |
|---|---|---|
| Discovery | JSON beacon on UDP 47999 every second with the device's name, port and static public key: multicast on every interface, subnet broadcast, unicast to known contacts and typed-in IPs, and every 10 s a unicast sweep of the local subnet (only /22 or smaller) | Many Wi-Fi networks drop multicast and broadcast between clients. Unicast gets through, and a device that hears a beacon answers at once, so one direction getting through is enough. A beacon is only a hint: it never changes a saved contact |
| Transport | Direct TCP between peers, one connection per transfer | No server |
| Authentication | Noise `IK` handshake (X25519, ChaCha20-Poly1305, BLAKE2s) between the two devices' static keys. The offer (name, file name, size) travels encrypted inside the first message | Proves both identities and hides metadata, with no extra round trip before data flows |
| Transfer key | A fresh random 128-bit AEGIS key per transfer, sent inside the Noise session | The bulk data path is unchanged |
| Cipher | AEGIS-128L, 128-bit key | Fastest AEAD on CPUs with AES instructions, several times faster than AES-GCM |
| Compression | LZ4 block per chunk. Chunks that save less than about 3% are sent raw | Fastest common codec. Already-compressed files skip compression |
| Chunking | 4 MiB chunks, each compressed and encrypted on its own with its index as the nonce | Chunks run in parallel on all cores with rayon while another thread handles the socket |

If the receiver accepts but can't create the file, it answers with the reason instead of dropping the connection, and the sender shows that reason. Declines and these error replies come before the receiver has proved its identity, so anyone on the network could forge one: the sender shows them as unconfirmed. Delivery is only shown after the receiver's authenticated acknowledgement.

Each frame is a 16-byte header (chunk index, plaintext length, body length plus LZ4 flag), then the ciphertext and a 16-byte tag. The header is authenticated as associated data. The receiver rejects out-of-order, tampered, truncated or oversized streams and deletes the partial file.

## Security limits

- First contact is trust on first use. Someone on your network can broadcast a fake beacon, and if you pick that device for your first send, your offer goes to them. After the first successful transfer, a pinned contact can't be impersonated. To be sure about a first contact, compare safety numbers before sending anything sensitive.
- Names are whatever each device says. Beacons show names and public keys to anyone on the network.
- An observer still sees who talks to whom, when, and roughly how much. An attacker on the network can block transfers or forge an unconfirmed decline.
- If someone later steals a receiver's identity key, they can decrypt offers (not payloads) recorded from earlier first messages.
- 128-bit transfer keys instead of 256-bit, for speed.
- Received file names are visible on disk (`report.pdf.beam`). The contents are not.

## Tests

```sh
cargo test --release
```

- Identity and handshake: key and fingerprint vectors, strict key encoding, a full Noise exchange, and rejection of a wrong receiver key, wrong prologue, low-order keys, tampering, swapped sessions and malformed frames.
- Codec: round trip, and rejection of tampered or replayed chunks.
- Transfer: a 17 MB file and a zero-byte file over loopback TCP, stored encrypted, checked for plaintext leaks, then decrypted and compared. Also a declined offer, a receiver that can't save, an impersonated sender, a substituted receiver, a tampering relay, a replayed first message, fallback between addresses, and cleanup after bad key records, truncation and disconnects.
- Profile: migration of a BEAM01 profile with history and files, a stable identity across reopens, refusal of malformed or newer state and of a second open, the pin and address rules, verification that survives a reopen and is refused for a changed key, and the contacts-only policy for unknown, archived, known and verified devices.
- Discovery: beacon validation, including spoofed IDs and v1 beacons, and the bounded peer table.
- UI: two app instances, each with its own identity and profile, run headlessly in one process. They find each other, then send a message, a file and an image through the real buttons. The first prompt must say "New device" and the next "Known (TOFU)", and both sides must pin each other only after delivery. Both sides then compare safety numbers through the UI, see the same number, mark each other verified, and the next prompt says "Verified". With contacts-only on, a stranger's waiting request is withdrawn, a new stranger is refused without a prompt, and the contact still gets through. Both sides must produce the image preview. The test also checks the Files filter, that history and files are encrypted on disk, that a same-name device with another key gets a warned row, that a spoofed beacon can't redirect sends or change saved contacts, and that Remove deletes the conversation.

Opt-in:

```sh
cargo test --release bench_1gb -- --ignored --nocapture                     # 1 GiB end-to-end throughput
BEAM_REMOTE=ip:port BEAM_REMOTE_KEY=<64 hex> cargo test --release remote_send -- --ignored --nocapture  # real message to another machine
```

`remote_send` needs the receiver's static public key, taken from a trusted source such as the other machine's screen, never from discovery.
