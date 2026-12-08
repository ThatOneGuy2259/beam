//! The Beam protocol, shared by the desktop app and the command-line client.
//!
//! - [`discovery`]: the UDP beacon that finds other Beam devices on the LAN.
//! - [`net`]: one transfer over TCP: the offer, the receiver's decision, the
//!   encrypted frames and the final ack.
//! - [`crypto`]: the X25519 key exchange, BLAKE3 key derivation and the
//!   per-chunk "compress then encrypt" codec.
//! - [`container`]: the `BEAMFIL1` at-rest format received files are stored in.
//!   It is local storage, not wire protocol.
//!
//! This crate has no UI and no profile storage. Callers pass in their identity
//! and keys; `beam-store` keeps them on disk.

pub mod container;
pub mod crypto;
pub mod discovery;
pub mod net;
