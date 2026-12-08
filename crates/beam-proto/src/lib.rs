//! The Beam protocol, shared by the desktop app and the command-line client.
//!
//! - [`identity`]: a device's static X25519 key, its peer ID and safety numbers.
//! - [`auth`]: the BEAM02 Noise IK handshake and its framing.
//! - [`discovery`]: the UDP beacon that finds other Beam devices on the LAN.
//! - [`discovery_server`]: the client for the optional discovery server, which
//!   finds devices on other networks.
//! - [`port_mapping`]: asks the router to forward the transfer port (NAT-PMP,
//!   then UPnP), so devices on other networks can connect.
//! - [`net`]: one transfer over a TCP connection or a QUIC stream: the
//!   authenticated offer, the receiver's decision, the transfer key, the
//!   encrypted frames and the final ack.
//! - [`relay`]: room files the members of a group room pass on to each
//!   other, so the sender uploads a file about once: one file key, wrapped
//!   for each member, and chunk requests between members.
//! - [`stun`]: learns a UDP socket's public address.
//! - [`punch`]: opens a direct UDP path through two NATs, coordinated through
//!   the discovery server.
//! - [`quic`]: QUIC on a punched UDP socket, behind blocking Read and Write.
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
pub mod punch;
pub mod quic;
pub mod relay;
pub mod stun;
