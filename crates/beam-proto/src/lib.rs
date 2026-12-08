//! The Beam protocol, shared by the desktop app and the command-line client.
//!
//! - [`identity`]: a device's static X25519 key, its peer ID and safety numbers.
//! - [`auth`]: the BEAM02 Noise IK handshake and its framing.
//! - [`discovery`]: the UDP beacon that finds other Beam devices on the LAN.
//! - [`discovery_server`]: the client for the optional discovery server, which
//!   finds devices on other networks.
//! - [`port_mapping`]: asks the router to forward the transfer port (NAT-PMP,
//!   then UPnP), so devices on other networks can connect.
//! - [`net`]: one transfer over TCP: the authenticated offer, the receiver's
//!   decision, the transfer key, the encrypted frames and the final ack.
//! - [`pairing`]: optional six-digit pairing (Noise XX, SPAKE2 and key
//!   confirmation) that verifies a device without comparing safety numbers.
//! - [`crypto`]: the per-chunk "compress then encrypt" codec.
//! - [`container`]: the `BEAMFIL1` at-rest format received files are stored in.
//!   It is local storage, not wire protocol.
//!
//! This crate has no UI and no profile storage. Callers pass in their identity
//! and keys; `beam-store` keeps them on disk.

pub mod auth;
pub mod container;
pub mod crypto;
pub mod discovery;
pub mod discovery_server;
pub mod identity;
pub mod net;
pub mod pairing;
pub mod port_mapping;
