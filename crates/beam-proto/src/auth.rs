//! BEAM02 authenticated handshake: Noise_IK_25519_ChaChaPoly_BLAKE2s with the
//! ASCII prologue `BEAM02`, framed over a byte stream.
//!
//! Flights (all lengths u16 little-endian, checked before allocating):
//!
//! ```text
//! S -> R  "BEAM02" | msg1_len | e, es, s, ss + encrypted offer   (97..=4192 bytes)
//! R -> S  0x00                                                   decline / expiry (advisory)
//! R -> S  0x02 | code | reason_len | reason (<= 256 B UTF-8)      policy / setup error (advisory)
//! R -> S  0x01 | 48 | e, ee, se + empty payload                   accept
//! S -> R  32 | transport record: 16-byte AEGIS key + tag           then the AEGIS chunk frames
//! R -> S  17 | transport record: status byte + tag                 final acknowledgement
//! ```
//!
//! snow's X25519 does not reject low-order points, so this module does: the
//! plaintext ephemeral of each handshake message is checked before snow sees it,
//! and the sender's decrypted static key before an offer is returned.
//!
//! This module only frames and authenticates bytes. Offer parsing, pins and
//! policy live with the callers.

use crate::crypto::{self, Key};
use crate::identity::{self, IdentityKeypair, PublicKey};
use snow::{HandshakeState, TransportState};
use std::io::{self, Read, Write};

pub const MAGIC: &[u8; 6] = b"BEAM02";
pub const PROLOGUE: &[u8] = b"BEAM02";
pub const NOISE_PARAMS: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";

const DH_LEN: usize = 32;
const TAG_LEN: usize = 16;
/// Largest encrypted offer plaintext.
pub const MAX_OFFER: usize = 4096;
/// e (32) + encrypted s (32 + 16) + offer tag (16).
const MSG1_OVERHEAD: usize = DH_LEN + DH_LEN + TAG_LEN + TAG_LEN;
const MIN_MSG1: usize = MSG1_OVERHEAD + 1;
pub const MAX_MSG1: usize = MSG1_OVERHEAD + MAX_OFFER;
/// e (32) + tag of the empty payload (16).
const MSG2_LEN: usize = DH_LEN + TAG_LEN;
pub const MAX_REASON: usize = 256;

const DECISION_DECLINE: u8 = 0x00;
const DECISION_ACCEPT: u8 = 0x01;
const DECISION_ERROR: u8 = 0x02;

/// Reserved error codes for the 0x02 reply.
pub mod error_code {
    pub const UNKNOWN_PEER_BLOCKED: u16 = 1;
    pub const INVALID_OFFER: u16 = 2;
    pub const DESTINATION_SETUP_FAILED: u16 = 3;
    pub const BUSY: u16 = 4;
    /// The receiver doesn't hold the room file a chunk request asked for.
    pub const NOT_AVAILABLE: u16 = 5;
}

pub fn noise_params() -> snow::params::NoiseParams {
    NOISE_PARAMS.parse().expect("valid Noise pattern")
}

pub(crate) fn noise_err(e: snow::Error) -> io::Error {
    // snow's errors carry no secrets; keep them short for logs.
    crypto::invalid(&format!("authentication failed: {e}"))
}

pub(crate) fn check_ephemeral(msg: &[u8]) -> io::Result<()> {
    let e: &[u8; DH_LEN] = msg[..DH_LEN].try_into().unwrap();
    if identity::is_low_order(e) {
        return Err(crypto::invalid("handshake ephemeral is a low-order point"));
    }
    Ok(())
}

pub(crate) fn read_u16(r: &mut impl Read) -> io::Result<u16> {
    let mut b = [0u8; 2];
    r.read_exact(&mut b)?;
    Ok(u16::from_le_bytes(b))
}

/// Sender state between message 1 and the receiver's reply.
pub struct Initiator {
    hs: HandshakeState,
    remote: PublicKey,
}

/// Starts a handshake to `remote`, the receiver's expected static key, carrying
/// the encrypted `offer`. Returns the complete message 1 frame to write.
pub fn begin_ik(local: &IdentityKeypair, remote: &PublicKey, offer: &[u8]) -> io::Result<(Initiator, Vec<u8>)> {
    begin_ik_with(local, remote, offer, PROLOGUE, None)
}

/// `fixed_e` pins the ephemeral secret, only to produce test vectors.
fn begin_ik_with(
    local: &IdentityKeypair,
    remote: &PublicKey,
    offer: &[u8],
    prologue: &[u8],
    fixed_e: Option<&[u8; 32]>,
) -> io::Result<(Initiator, Vec<u8>)> {
    if offer.is_empty() || offer.len() > MAX_OFFER {
        return Err(crypto::invalid("offer must be 1..=4096 bytes"));
    }
    let mut builder = snow::Builder::new(noise_params())
        .local_private_key(local.secret_bytes())
        .and_then(|b| b.remote_public_key(remote.as_bytes()))
        .and_then(|b| b.prologue(prologue))
        .map_err(noise_err)?;
    if let Some(e) = fixed_e {
        builder = builder.fixed_ephemeral_key_for_testing_only(e);
    }
    let mut hs = builder.build_initiator().map_err(noise_err)?;
    let mut msg = vec![0u8; MSG1_OVERHEAD + offer.len()];
    let n = hs.write_message(offer, &mut msg).map_err(noise_err)?;
    debug_assert_eq!(n, msg.len());
    let mut frame = Vec::with_capacity(MAGIC.len() + 2 + n);
    frame.extend_from_slice(MAGIC);
    frame.extend_from_slice(&(n as u16).to_le_bytes());
    frame.extend_from_slice(&msg[..n]);
    Ok((Initiator { hs, remote: *remote }, frame))
}

/// An authenticated message 1: the sender proved possession of `sender`'s
/// secret, and `offer` is exactly what it encrypted. Single use: [`accept`]
/// consumes it, and dropping it abandons the handshake.
///
/// [`accept`]: IkOffer::accept
pub struct IkOffer {
    hs: HandshakeState,
    pub sender: PublicKey,
    pub offer: Vec<u8>,
    /// BLAKE3 of the message 1 bytes, for the receiver's replay cache.
    pub msg_hash: [u8; 32],
}

/// Reads and authenticates message 1, including the `BEAM02` magic.
pub fn read_ik_offer(local: &IdentityKeypair, r: &mut impl Read) -> io::Result<IkOffer> {
    read_ik_offer_with(local, r, None)
}

/// `fixed_e` pins the responder's ephemeral secret, only to produce test vectors.
fn read_ik_offer_with(local: &IdentityKeypair, r: &mut impl Read, fixed_e: Option<&[u8; 32]>) -> io::Result<IkOffer> {
    let mut magic = [0u8; 6];
    r.read_exact(&mut magic)?;
    if &magic != MAGIC {
        return Err(crypto::invalid("not a BEAM02 connection"));
    }
    let len = read_u16(r)? as usize;
    if !(MIN_MSG1..=MAX_MSG1).contains(&len) {
        return Err(crypto::invalid("handshake message 1 has an invalid length"));
    }
    let mut msg = vec![0u8; len];
    r.read_exact(&mut msg)?;
    check_ephemeral(&msg)?;

    let mut builder = snow::Builder::new(noise_params())
        .local_private_key(local.secret_bytes())
        .and_then(|b| b.prologue(PROLOGUE))
        .map_err(noise_err)?;
    if let Some(e) = fixed_e {
        builder = builder.fixed_ephemeral_key_for_testing_only(e);
    }
    let mut hs = builder.build_responder().map_err(noise_err)?;
    let mut offer = vec![0u8; len];
    let n = hs.read_message(&msg, &mut offer).map_err(noise_err)?;
    offer.truncate(n);

    let raw: [u8; DH_LEN] = hs
        .get_remote_static()
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| crypto::invalid("handshake carried no sender key"))?;
    let sender = PublicKey::from_bytes(raw).map_err(|_| crypto::invalid("sender static key is a low-order point"))?;
    Ok(IkOffer { hs, sender, offer, msg_hash: *blake3::hash(&msg).as_bytes() })
}

impl IkOffer {
    /// Completes the handshake. Returns the transport session and the accept
    /// frame (0x01, length, message 2) to write.
    pub fn accept(mut self) -> io::Result<(Session, Vec<u8>)> {
        let mut msg = [0u8; MSG2_LEN];
        let n = self.hs.write_message(&[], &mut msg).map_err(noise_err)?;
        debug_assert_eq!(n, MSG2_LEN);
        let mut frame = Vec::with_capacity(3 + MSG2_LEN);
        frame.push(DECISION_ACCEPT);
        frame.extend_from_slice(&(MSG2_LEN as u16).to_le_bytes());
        frame.extend_from_slice(&msg);
        let ts = self.hs.into_transport_mode().map_err(noise_err)?;
        Ok((Session { ts, remote: self.sender }, frame))
    }
}

/// The advisory decline / expiry reply.
pub fn decline_reply() -> [u8; 1] {
    [DECISION_DECLINE]
}

/// The advisory policy / setup error reply. `reason` is sanitized and cut to
/// [`MAX_REASON`] bytes on a character boundary.
pub fn error_reply(code: u16, reason: &str) -> Vec<u8> {
    let reason = sanitize_reason(reason);
    let mut frame = Vec::with_capacity(5 + reason.len());
    frame.push(DECISION_ERROR);
    frame.extend_from_slice(&code.to_le_bytes());
    frame.extend_from_slice(&(reason.len() as u16).to_le_bytes());
    frame.extend_from_slice(reason.as_bytes());
    frame
}

fn sanitize_reason(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars().map(|c| if c.is_control() { ' ' } else { c }) {
        if out.len() + c.len_utf8() > MAX_REASON {
            break;
        }
        out.push(c);
    }
    out
}

/// The receiver's answer to message 1.
pub enum Reply {
    /// Message 2 authenticated: the receiver holds the expected static key.
    Accepted(Session),
    /// Unauthenticated: anyone on the path could have sent it.
    Declined,
    /// Unauthenticated: anyone on the path could have sent it.
    Refused { code: u16, reason: String },
}

/// Reads the receiver's reply and, on accept, authenticates message 2.
pub fn finish_ik(init: Initiator, r: &mut impl Read) -> io::Result<Reply> {
    let mut decision = [0u8; 1];
    r.read_exact(&mut decision)?;
    match decision[0] {
        DECISION_DECLINE => Ok(Reply::Declined),
        DECISION_ERROR => {
            let code = read_u16(r)?;
            let len = read_u16(r)? as usize;
            if len > MAX_REASON {
                return Err(crypto::invalid("error reason is too long"));
            }
            let mut reason = vec![0u8; len];
            r.read_exact(&mut reason)?;
            Ok(Reply::Refused { code, reason: sanitize_reason(&String::from_utf8_lossy(&reason)) })
        }
        DECISION_ACCEPT => {
            if read_u16(r)? as usize != MSG2_LEN {
                return Err(crypto::invalid("handshake message 2 has an invalid length"));
            }
            let mut msg = [0u8; MSG2_LEN];
            r.read_exact(&mut msg)?;
            check_ephemeral(&msg)?;
            let Initiator { mut hs, remote } = init;
            let mut payload = [0u8; MSG2_LEN];
            if hs.read_message(&msg, &mut payload).map_err(noise_err)? != 0 {
                return Err(crypto::invalid("handshake message 2 carried a payload"));
            }
            let ts = hs.into_transport_mode().map_err(noise_err)?;
            Ok(Reply::Accepted(Session { ts, remote }))
        }
        _ => Err(crypto::invalid("unknown reply to handshake")),
    }
}

/// An established, mutually authenticated Noise transport.
pub struct Session {
    ts: TransportState,
    remote: PublicKey,
}

/// Final acknowledgement status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ack {
    /// Verified and written.
    Delivered,
    /// Receive or write failure (best effort).
    Failed,
}

impl Session {
    /// The authenticated static key of the other side.
    pub fn remote(&self) -> &PublicKey {
        &self.remote
    }

    pub(crate) fn write_record(&mut self, w: &mut impl Write, plain: &[u8]) -> io::Result<()> {
        let mut frame = vec![0u8; 2 + plain.len() + TAG_LEN];
        let n = self.ts.write_message(plain, &mut frame[2..]).map_err(noise_err)?;
        frame[..2].copy_from_slice(&(n as u16).to_le_bytes());
        frame.truncate(2 + n);
        w.write_all(&frame)
    }

    /// Reads one record of any length from 1 to `max` plaintext bytes.
    pub(crate) fn read_record_upto(&mut self, r: &mut impl Read, max: usize) -> io::Result<Vec<u8>> {
        let len = read_u16(r)? as usize;
        if !(TAG_LEN + 1..=max + TAG_LEN).contains(&len) {
            return Err(crypto::invalid("transport record has an invalid length"));
        }
        let mut msg = vec![0u8; len];
        r.read_exact(&mut msg)?;
        let mut plain = vec![0u8; len];
        let n = self.ts.read_message(&msg, &mut plain).map_err(noise_err)?;
        plain.truncate(n);
        Ok(plain)
    }

    fn read_record<const N: usize>(&mut self, r: &mut impl Read) -> io::Result<[u8; N]> {
        if read_u16(r)? as usize != N + TAG_LEN {
            return Err(crypto::invalid("transport record has an invalid length"));
        }
        let mut msg = vec![0u8; N + TAG_LEN];
        r.read_exact(&mut msg)?;
        let mut plain = vec![0u8; msg.len()];
        let n = self.ts.read_message(&msg, &mut plain).map_err(noise_err)?;
        debug_assert_eq!(n, N);
        Ok(plain[..N].try_into().unwrap())
    }
}

/// Sender: hands the receiver the fresh AEGIS key for this transfer.
pub fn write_transfer_key(s: &mut Session, w: &mut impl Write, key: &Key) -> io::Result<()> {
    s.write_record(w, key)
}

/// Receiver: authenticates and returns the AEGIS key before any chunk is read.
pub fn read_transfer_key(s: &mut Session, r: &mut impl Read) -> io::Result<Key> {
    s.read_record::<16>(r)
}

/// Receiver: reports the outcome of the transfer.
pub fn write_ack(s: &mut Session, w: &mut impl Write, ack: Ack) -> io::Result<()> {
    s.write_record(w, &[match ack {
        Ack::Delivered => 0x01,
        Ack::Failed => 0x02,
    }])
}

/// Sender: reads the outcome. Only an `Ok(Ack::Delivered)` proves delivery.
pub fn read_ack(s: &mut Session, r: &mut impl Read) -> io::Result<Ack> {
    match s.read_record::<1>(r)?[0] {
        0x01 => Ok(Ack::Delivered),
        0x02 => Ok(Ack::Failed),
        _ => Err(crypto::invalid("unknown acknowledgement status")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::tests::{alice, bob, raw, LOW_ORDER};
    use std::io::Cursor;

    const OFFER: &[u8] = br#"{"from_id":"x","from_name":"Alice","kind":"Text","size":5,"port":0}"#;

    fn offer_to_bob() -> (Initiator, Vec<u8>) {
        begin_ik(&alice(), bob().public(), OFFER).unwrap()
    }

    fn accepted(reply: Reply) -> Session {
        match reply {
            Reply::Accepted(s) => s,
            _ => panic!("expected accept"),
        }
    }

    fn err_text(e: io::Error) -> String {
        e.to_string()
    }

    /// Runs one full exchange and returns both sessions plus the wire sizes seen.
    fn handshake() -> (Session, Session) {
        let (init, msg1) = offer_to_bob();
        let pending = read_ik_offer(&bob(), &mut Cursor::new(&msg1)).unwrap();
        let (resp, msg2) = pending.accept().unwrap();
        (accepted(finish_ik(init, &mut Cursor::new(&msg2)).unwrap()), resp)
    }

    #[test]
    fn ik_exchange_key_handoff_and_ack() {
        let (init, msg1) = offer_to_bob();
        assert_eq!(&msg1[..6], b"BEAM02");
        assert_eq!(u16::from_le_bytes([msg1[6], msg1[7]]) as usize, 96 + OFFER.len());
        assert_eq!(msg1.len(), 8 + 96 + OFFER.len());
        // The offer is not visible on the wire.
        assert!(!msg1.windows(5).any(|w| w == b"Alice"));

        let pending = read_ik_offer(&bob(), &mut Cursor::new(&msg1)).unwrap();
        assert_eq!(pending.sender, *alice().public(), "remote static is the sender's identity");
        assert_eq!(pending.offer, OFFER);

        let (mut resp, msg2) = pending.accept().unwrap();
        assert_eq!(msg2.len(), 1 + 2 + 48);
        assert_eq!(&msg2[..3], &[0x01, 48, 0]);
        let mut sender = accepted(finish_ik(init, &mut Cursor::new(&msg2)).unwrap());
        assert_eq!(sender.remote(), bob().public());
        assert_eq!(resp.remote(), alice().public());

        let key = crypto::random_key();
        let mut wire = Vec::new();
        write_transfer_key(&mut sender, &mut wire, &key).unwrap();
        assert_eq!(wire.len(), 2 + 32);
        assert_eq!(&wire[..2], &32u16.to_le_bytes());
        assert!(!wire.windows(16).any(|w| w == key));
        assert_eq!(read_transfer_key(&mut resp, &mut Cursor::new(&wire)).unwrap(), key);

        for ack in [Ack::Delivered, Ack::Failed] {
            let mut wire = Vec::new();
            write_ack(&mut resp, &mut wire, ack).unwrap();
            assert_eq!(wire.len(), 2 + 17);
            assert_eq!(read_ack(&mut sender, &mut Cursor::new(&wire)).unwrap(), ack);
        }
    }

    #[test]
    fn largest_offer_fits_and_bounds_are_enforced() {
        let big = vec![b'x'; MAX_OFFER];
        let (_, msg1) = begin_ik(&alice(), bob().public(), &big).unwrap();
        assert_eq!(msg1.len() - 8, 4192);
        assert_eq!(read_ik_offer(&bob(), &mut Cursor::new(&msg1)).unwrap().offer, big);

        assert!(begin_ik(&alice(), bob().public(), &[]).is_err());
        assert!(begin_ik(&alice(), bob().public(), &vec![b'x'; MAX_OFFER + 1]).is_err());
    }

    #[test]
    fn wrong_receiver_key_fails_before_any_offer() {
        let carol = IdentityKeypair::generate();
        let (_, msg1) = begin_ik(&alice(), carol.public(), OFFER).unwrap();
        let e = read_ik_offer(&bob(), &mut Cursor::new(&msg1)).err().unwrap();
        assert!(err_text(e).contains("authentication failed"));
    }

    #[test]
    fn wrong_prologue_fails() {
        let (_, msg1) = begin_ik_with(&alice(), bob().public(), OFFER, b"BEAM01", None).unwrap();
        assert_eq!(&msg1[..6], MAGIC, "only the prologue differs");
        assert!(read_ik_offer(&bob(), &mut Cursor::new(&msg1)).is_err());
    }

    #[test]
    fn noncontributory_ephemerals_are_rejected_before_noise() {
        // snow alone does not reject these; the error text shows our check fired.
        let (_, msg1) = offer_to_bob();
        for bad in LOW_ORDER {
            let mut m = msg1.clone();
            m[8..40].copy_from_slice(&raw(bad));
            let e = read_ik_offer(&bob(), &mut Cursor::new(&m)).err().unwrap();
            assert!(err_text(e).contains("low-order"), "{bad}");
        }
        for bad in LOW_ORDER {
            let (init, msg1) = offer_to_bob();
            let (_, mut msg2) = read_ik_offer(&bob(), &mut Cursor::new(&msg1)).unwrap().accept().unwrap();
            msg2[3..35].copy_from_slice(&raw(bad));
            let e = finish_ik(init, &mut Cursor::new(&msg2)).err().unwrap();
            assert!(err_text(e).contains("low-order"), "{bad}");
        }
    }

    #[test]
    fn tampering_fails_authentication() {
        let (_, msg1) = offer_to_bob();
        // Encrypted static key, its tag, the offer body and the offer tag.
        for at in [8 + 32, 8 + 32 + 32, 8 + 96, msg1.len() - 1] {
            let mut m = msg1.clone();
            m[at] ^= 1;
            assert!(read_ik_offer(&bob(), &mut Cursor::new(&m)).is_err(), "byte {at}");
        }

        let (init, msg1) = offer_to_bob();
        let (_, mut msg2) = read_ik_offer(&bob(), &mut Cursor::new(&msg1)).unwrap().accept().unwrap();
        *msg2.last_mut().unwrap() ^= 1;
        assert!(finish_ik(init, &mut Cursor::new(&msg2)).is_err());

        let (mut s, mut r) = handshake();
        let mut wire = Vec::new();
        write_transfer_key(&mut s, &mut wire, &[9; 16]).unwrap();
        wire[5] ^= 1;
        assert!(read_transfer_key(&mut r, &mut Cursor::new(&wire)).is_err());

        let (mut s, mut r) = handshake();
        let mut wire = Vec::new();
        write_ack(&mut r, &mut wire, Ack::Failed).unwrap();
        wire[2] ^= 0x03; // try to turn Failed (0x02) into Delivered (0x01)
        assert!(read_ack(&mut s, &mut Cursor::new(&wire)).is_err());
    }

    #[test]
    fn message_2_from_another_session_is_rejected() {
        let (init1, m1) = offer_to_bob();
        let (_init2, m2) = offer_to_bob();
        let _ = read_ik_offer(&bob(), &mut Cursor::new(&m1)).unwrap().accept().unwrap();
        let (_, reply2) = read_ik_offer(&bob(), &mut Cursor::new(&m2)).unwrap().accept().unwrap();
        assert!(finish_ik(init1, &mut Cursor::new(&reply2)).is_err());
    }

    #[test]
    fn records_from_another_session_are_rejected() {
        let (mut s1, _r1) = handshake();
        let (_s2, mut r2) = handshake();
        let mut wire = Vec::new();
        write_transfer_key(&mut s1, &mut wire, &[1; 16]).unwrap();
        assert!(read_transfer_key(&mut r2, &mut Cursor::new(&wire)).is_err());
    }

    #[test]
    fn malformed_message_1() {
        let (_, msg1) = offer_to_bob();
        let mut bad_magic = msg1.clone();
        bad_magic[5] = b'1';
        assert!(err_text(read_ik_offer(&bob(), &mut Cursor::new(&bad_magic)).err().unwrap()).contains("BEAM02"));

        // Out-of-range lengths are refused from the header alone, before reading a body.
        for len in [0u16, 96, 4193, u16::MAX] {
            let mut m = MAGIC.to_vec();
            m.extend_from_slice(&len.to_le_bytes());
            let e = read_ik_offer(&bob(), &mut Cursor::new(&m)).err().unwrap();
            assert_eq!(e.kind(), io::ErrorKind::InvalidData, "len {len}");
        }

        let e = read_ik_offer(&bob(), &mut Cursor::new(&msg1[..msg1.len() - 1])).err().unwrap();
        assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof);
        assert!(read_ik_offer(&bob(), &mut Cursor::new(&msg1[..4])).is_err());
    }

    #[test]
    fn decline_and_error_replies() {
        let (init, _) = offer_to_bob();
        assert!(matches!(finish_ik(init, &mut Cursor::new(&decline_reply())).unwrap(), Reply::Declined));

        let (init, _) = offer_to_bob();
        let frame = error_reply(error_code::BUSY, "busy\nright now");
        match finish_ik(init, &mut Cursor::new(&frame)).unwrap() {
            Reply::Refused { code, reason } => {
                assert_eq!(code, 4);
                assert_eq!(reason, "busy right now");
            }
            _ => panic!("expected refusal"),
        }

        // Long reasons are cut on a character boundary.
        let frame = error_reply(error_code::INVALID_OFFER, &"é".repeat(200));
        let len = u16::from_le_bytes([frame[3], frame[4]]) as usize;
        assert_eq!(len, 256);
        assert!(std::str::from_utf8(&frame[5..]).is_ok());

        // A forged over-long reason or unknown decision byte is an error.
        let (init, _) = offer_to_bob();
        let mut forged = vec![0x02, 1, 0];
        forged.extend_from_slice(&257u16.to_le_bytes());
        assert!(finish_ik(init, &mut Cursor::new(&forged)).is_err());
        let (init, _) = offer_to_bob();
        assert!(finish_ik(init, &mut Cursor::new(&[0x03])).is_err());
    }

    #[test]
    fn malformed_message_2_and_records() {
        for len in [0u16, 47, 49] {
            let (init, _) = offer_to_bob();
            let mut m = vec![0x01];
            m.extend_from_slice(&len.to_le_bytes());
            m.extend_from_slice(&[0; 64]);
            assert!(finish_ik(init, &mut Cursor::new(&m)).is_err(), "len {len}");
        }
        let (init, msg1) = offer_to_bob();
        let (_, msg2) = read_ik_offer(&bob(), &mut Cursor::new(&msg1)).unwrap().accept().unwrap();
        assert_eq!(finish_ik(init, &mut Cursor::new(&msg2[..20])).err().unwrap().kind(), io::ErrorKind::UnexpectedEof);

        let (mut s, mut r) = handshake();
        for len in [0u16, 31, 33] {
            let mut m = len.to_le_bytes().to_vec();
            m.extend_from_slice(&[0; 40]);
            assert!(read_transfer_key(&mut r, &mut Cursor::new(&m)).is_err());
            assert!(read_ack(&mut s, &mut Cursor::new(&m)).is_err());
        }
        // Truncated key record and EOF instead of an acknowledgement.
        let mut wire = Vec::new();
        write_transfer_key(&mut s, &mut wire, &[2; 16]).unwrap();
        assert!(read_transfer_key(&mut r, &mut Cursor::new(&wire[..20])).is_err());
        assert!(read_ack(&mut s, &mut Cursor::new(&[] as &[u8])).is_err());
    }

    #[test]
    fn unknown_ack_status_is_an_error() {
        let (mut s, mut r) = handshake();
        let mut wire = Vec::new();
        r.write_record(&mut wire, &[0x03]).unwrap();
        assert!(read_ack(&mut s, &mut Cursor::new(&wire)).is_err());
    }
}

/// Checks the handshake against the published vectors (docs/PROTOCOL.md,
/// "Test vectors"). Run with `BEAM_PRINT_VECTORS=1 ... -- --nocapture` to print
/// the values this implementation produces.
#[cfg(test)]
mod spec_vectors {
    use super::*;
    use crate::identity::{self, IdentityKeypair};
    use std::io::Cursor;

    fn unhex(v: &serde_json::Value) -> Vec<u8> {
        let s = v.as_str().unwrap();
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn arr32(v: &serde_json::Value) -> [u8; 32] {
        unhex(v).try_into().unwrap()
    }

    #[test]
    fn spec_test_vectors() {
        let v: serde_json::Value = serde_json::from_str(include_str!("../../../docs/test-vectors.json")).unwrap();
        let print = std::env::var_os("BEAM_PRINT_VECTORS").is_some();

        let id = &v["identity"];
        let sender = IdentityKeypair::from_secret_bytes(arr32(&id["sender_secret"]));
        let receiver = IdentityKeypair::from_secret_bytes(arr32(&id["receiver_secret"]));
        if print {
            eprintln!("sender_public {}\nsender_id {}", sender.public().to_hex(), sender.peer_id());
            eprintln!("receiver_public {}\nreceiver_id {}", receiver.public().to_hex(), receiver.peer_id());
            eprintln!("fingerprint {}", identity::fingerprint(sender.public(), receiver.public()));
        }
        assert_eq!(sender.public().as_bytes()[..], unhex(&id["sender_public"]));
        assert_eq!(receiver.public().as_bytes()[..], unhex(&id["receiver_public"]));
        assert_eq!(sender.peer_id(), id["sender_id"].as_str().unwrap());
        assert_eq!(receiver.peer_id(), id["receiver_id"].as_str().unwrap());
        assert_eq!(identity::fingerprint(sender.public(), receiver.public()), id["fingerprint"].as_str().unwrap());
        for k in v["low_order_keys"].as_array().unwrap() {
            assert!(identity::decode_public_key(k.as_str().unwrap()).is_err());
        }

        let h = &v["handshake"];
        let offer = h["offer_json"].as_str().unwrap().as_bytes();
        let (init, msg1) = begin_ik_with(&sender, receiver.public(), offer, PROLOGUE, Some(&arr32(&h["sender_ephemeral_secret"]))).unwrap();
        let pending = read_ik_offer_with(&receiver, &mut Cursor::new(&msg1), Some(&arr32(&h["receiver_ephemeral_secret"]))).unwrap();
        assert_eq!(pending.sender, *sender.public());
        assert_eq!(pending.offer, offer);
        let (mut resp, accept) = pending.accept().unwrap();
        let Reply::Accepted(mut init) = finish_ik(init, &mut Cursor::new(&accept)).unwrap() else { panic!() };
        let key: crypto::Key = unhex(&h["transfer_key"]).try_into().unwrap();
        let mut key_record = Vec::new();
        write_transfer_key(&mut init, &mut key_record, &key).unwrap();
        assert_eq!(read_transfer_key(&mut resp, &mut Cursor::new(&key_record)).unwrap(), key);
        let payload = h["payload_text"].as_str().unwrap().as_bytes();
        let frames = crypto::seal(&key, 0, payload);
        let mut ack = Vec::new();
        write_ack(&mut resp, &mut ack, Ack::Delivered).unwrap();
        assert_eq!(read_ack(&mut init, &mut Cursor::new(&ack)).unwrap(), Ack::Delivered);
        if print {
            eprintln!("message1 {}\naccept {}\nkey_record {}\nframes {}\nack {}", hex(&msg1), hex(&accept), hex(&key_record), hex(&frames), hex(&ack));
            eprintln!("decline {}\nerror {}", hex(&decline_reply()), hex(&error_reply(error_code::UNKNOWN_PEER_BLOCKED, "this device only accepts known contacts")));
        }
        assert_eq!(hex(&msg1), h["sender_message1"].as_str().unwrap());
        assert_eq!(hex(&accept), h["receiver_accept"].as_str().unwrap());
        assert_eq!(hex(&key_record), h["sender_key_record"].as_str().unwrap());
        assert_eq!(hex(&frames), h["sender_frames"].as_str().unwrap());
        assert_eq!(hex(&ack), h["receiver_ack"].as_str().unwrap());
        assert_eq!(hex(&decline_reply()), h["receiver_decline"].as_str().unwrap());
        assert_eq!(hex(&error_reply(error_code::UNKNOWN_PEER_BLOCKED, "this device only accepts known contacts")), h["receiver_error"].as_str().unwrap());
        // A receiver reads the published message 1 as well.
        let theirs = read_ik_offer(&receiver, &mut Cursor::new(unhex(&h["sender_message1"]))).unwrap();
        assert_eq!(theirs.offer, offer);

        for f in v["frames"].as_array().unwrap() {
            let key: crypto::Key = unhex(&f["key"]).try_into().unwrap();
            let (plain, frame) = (unhex(&f["plaintext"]), unhex(&f["frame"]));
            let head: [u8; crypto::HEADER] = frame[..crypto::HEADER].try_into().unwrap();
            let hdr = crypto::parse_header(&head).unwrap();
            assert_eq!(hdr.idx, f["index"].as_u64().unwrap());
            assert_eq!(hdr.compressed, f["lz4"].as_bool().unwrap());
            assert_eq!(crypto::open(&key, &head, frame[crypto::HEADER..].to_vec()).unwrap(), plain);
            if !hdr.compressed {
                // LZ4 output may differ between encoders, so only raw frames must match byte for byte.
                assert_eq!(crypto::seal(&key, hdr.idx, &plain), frame);
            }
        }
    }
}
