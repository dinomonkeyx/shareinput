//! CPace symmetric PAKE (`ristretto255`) pairing primitives, 6-digit PIN helpers,
//! Short Authentication String (SAS) formatting, and paired-beacon key derivation.

use crate::noise::PSK_LEN;
use crate::wire::{FrameHeader, MSG_PAIRED_BEACON, PairedBeacon};
use crate::ProtoError;
use blake2::{
    digest::{KeyInit, Mac, Update},
    Blake2s256, Blake2sMac, Digest,
};
use pakery_cpace::{CpaceCiphersuite, CpaceInitiator, CpaceMode, CpaceResponder, InitiatorState};
use pakery_crypto::{Ristretto255Group, Sha512Hash};
use rand_core::CryptoRng;
use zerocopy::{FromBytes, IntoBytes};
use zeroize::{Zeroize, ZeroizeOnDrop};

type Blake2sMac128 = Blake2sMac<blake2::digest::consts::U16>;

pub const PIN_DIGITS: usize = 6;
pub const BEACON_KEY_LEN: usize = 32;
pub const BEACON_EPOCH_SECS: u64 = 30;
pub const CPACE_SHARE_LEN: usize = 32;

const BEACON_KDF_LABEL: &[u8] = b"kvm-beacon-v1";
const PSK_KDF_LABEL: &[u8] = b"kvm-noise-psk-v1";
const SAS_KDF_LABEL: &[u8] = b"kvm-sas-v1";
const CPACE_CHANNEL_ID: &[u8] = b"lan-kvm-pairing-v1";
const DIRECT_CHANNEL_ID: &[u8] = b"shareinput-direct-accept-v1";
const DIRECT_SECRET_LABEL: &[u8] = b"accept";

/// Concrete CPace ciphersuite pinned to Ristretto255 + SHA-512 per `draft-irtf-cfrg-cpace-21`.
pub struct LanKvmCpaceSuite;

impl CpaceCiphersuite for LanKvmCpaceSuite {
    type Group = Ristretto255Group;
    type Hash = Sha512Hash;
    const DSI: &'static [u8] = b"CPaceRistretto255-LanKvm-v1";
    const HASH_BLOCK_SIZE: usize = 128;
    const FIELD_SIZE_BYTES: usize = 32;
}

/// Zeroizing wrapper for derived pairing output.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PairingSecrets {
    pub noise_psk: [u8; PSK_LEN],
    pub beacon_key: [u8; BEACON_KEY_LEN],
    /// 6-digit Short Authentication String shown on both machines for MITM verification.
    #[zeroize(skip)]
    pub sas_code: [u8; PIN_DIGITS],
}

/// Formats a random `u32` uniformly into a 6-digit ASCII PIN (`b"000000"..=b"999999"`).
pub fn pin_from_random(raw: u32) -> [u8; PIN_DIGITS] {
    let mut val = raw % 1_000_000;
    let mut out = [b'0'; PIN_DIGITS];
    let mut i = PIN_DIGITS;
    while i > 0 {
        i -= 1;
        out[i] = b'0' + (val % 10) as u8;
        val /= 10;
    }
    out
}

/// Validates that a PIN contains exactly 6 ASCII digits.
pub fn validate_pin(pin: &[u8]) -> Result<[u8; PIN_DIGITS], ProtoError> {
    if pin.len() != PIN_DIGITS {
        return Err(ProtoError::InvalidPin);
    }
    let mut out = [0u8; PIN_DIGITS];
    let mut i = 0;
    while i < PIN_DIGITS {
        if !pin[i].is_ascii_digit() {
            return Err(ProtoError::InvalidPin);
        }
        out[i] = pin[i];
        i += 1;
    }
    Ok(out)
}

/// Derives a domain-separated 32-byte key from a secret and label using BLAKE2s-256.
pub fn kdf_blake2s(secret: &[u8], label: &[u8], context: &[u8]) -> [u8; 32] {
    let mut hasher = Blake2s256::new();
    Digest::update(&mut hasher, (label.len() as u32).to_le_bytes());
    Digest::update(&mut hasher, label);
    Digest::update(&mut hasher, (secret.len() as u32).to_le_bytes());
    Digest::update(&mut hasher, secret);
    Digest::update(&mut hasher, (context.len() as u32).to_le_bytes());
    Digest::update(&mut hasher, context);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Derives the paired discovery beacon key: `KDF(psk, "kvm-beacon-v1")`.
pub fn derive_beacon_key(psk: &[u8; PSK_LEN]) -> [u8; BEACON_KEY_LEN] {
    kdf_blake2s(psk, BEACON_KDF_LABEL, b"")
}

/// Derives the `Noise_IKpsk2` PSK, beacon key, and 6-digit SAS from the CPace session key
/// and both peers' static X25519 public keys (binding static identity into pairing).
pub fn derive_pairing_secrets(
    cpace_session_key: &[u8],
    initiator_static_pub: &[u8; 32],
    responder_static_pub: &[u8; 32],
) -> PairingSecrets {
    let mut ctx = [0u8; 64];
    ctx[..32].copy_from_slice(initiator_static_pub);
    ctx[32..64].copy_from_slice(responder_static_pub);

    let noise_psk = kdf_blake2s(cpace_session_key, PSK_KDF_LABEL, &ctx);
    let beacon_key = derive_beacon_key(&noise_psk);
    let sas_bytes = kdf_blake2s(cpace_session_key, SAS_KDF_LABEL, &ctx);
    let sas_raw = u32::from_le_bytes([sas_bytes[0], sas_bytes[1], sas_bytes[2], sas_bytes[3]]);
    let sas_code = pin_from_random(sas_raw);

    PairingSecrets {
        noise_psk,
        beacon_key,
        sas_code,
    }
}

/// Initiator state for one CPace pairing attempt.
pub struct PairingInitiator {
    inner: InitiatorState<LanKvmCpaceSuite>,
    local_static_pub: [u8; 32],
}

impl PairingInitiator {
    /// Begins a CPace pairing exchange using the shared 6-digit PIN and session ID.
    pub fn start<R: CryptoRng>(
        pin: &[u8; PIN_DIGITS],
        session_id: &[u8],
        local_static_pub: [u8; 32],
        rng: &mut R,
    ) -> Result<([u8; CPACE_SHARE_LEN], Self), ProtoError> {
        let (ya, inner) = CpaceInitiator::<LanKvmCpaceSuite>::start(
            pin,
            CPACE_CHANNEL_ID,
            session_id,
            &local_static_pub,
            rng,
        )
        .map_err(|_| ProtoError::Pairing)?;
        let mut share = [0u8; CPACE_SHARE_LEN];
        if ya.len() != CPACE_SHARE_LEN {
            return Err(ProtoError::Pairing);
        }
        share.copy_from_slice(&ya);
        Ok((share, Self { inner, local_static_pub }))
    }

    /// Completes the initiator side once the responder's share and static public key arrive.
    pub fn finish(
        self,
        responder_share: &[u8; CPACE_SHARE_LEN],
        responder_static_pub: [u8; 32],
    ) -> Result<PairingSecrets, ProtoError> {
        let output = self
            .inner
            .finish(responder_share, &responder_static_pub, CpaceMode::InitiatorResponder)
            .map_err(|_| ProtoError::Pairing)?;
        Ok(derive_pairing_secrets(
            output.isk.as_bytes(),
            &self.local_static_pub,
            &responder_static_pub,
        ))
    }
}

/// Executes the responder side of a CPace pairing exchange in a single step.
pub fn respond_pairing<R: CryptoRng>(
    initiator_share: &[u8; CPACE_SHARE_LEN],
    initiator_static_pub: &[u8; 32],
    local_static_pub: [u8; 32],
    pin: &[u8; PIN_DIGITS],
    session_id: &[u8],
    rng: &mut R,
) -> Result<([u8; CPACE_SHARE_LEN], PairingSecrets), ProtoError> {
    let (yb, output) = CpaceResponder::<LanKvmCpaceSuite>::respond(
        initiator_share,
        pin,
        CPACE_CHANNEL_ID,
        session_id,
        initiator_static_pub,
        &local_static_pub,
        CpaceMode::InitiatorResponder,
        rng,
    )
    .map_err(|_| ProtoError::Pairing)?;
    if yb.len() != CPACE_SHARE_LEN {
        return Err(ProtoError::Pairing);
    }
    let mut share = [0u8; CPACE_SHARE_LEN];
    share.copy_from_slice(&yb);
    let secrets = derive_pairing_secrets(
        output.isk.as_bytes(),
        initiator_static_pub,
        &local_static_pub,
    );
    Ok((share, secrets))
}

/// Begins a PIN-less direct-accept pairing exchange (forward-secret ephemeral Ristretto255
/// agreement). Security relies on both users visually verifying the derived 6-digit code
/// and the host clicking Accept.
pub fn start_direct_pairing<R: CryptoRng>(
    session_id: &[u8],
    local_static_pub: [u8; 32],
    rng: &mut R,
) -> Result<([u8; CPACE_SHARE_LEN], PairingInitiator), ProtoError> {
    let (ya, inner) = CpaceInitiator::<LanKvmCpaceSuite>::start(
        DIRECT_SECRET_LABEL,
        DIRECT_CHANNEL_ID,
        session_id,
        &local_static_pub,
        rng,
    )
    .map_err(|_| ProtoError::Pairing)?;
    let mut share = [0u8; CPACE_SHARE_LEN];
    if ya.len() != CPACE_SHARE_LEN {
        return Err(ProtoError::Pairing);
    }
    share.copy_from_slice(&ya);
    Ok((share, PairingInitiator { inner, local_static_pub }))
}

/// Responder step for a PIN-less direct-accept pairing exchange.
pub fn respond_direct_pairing<R: CryptoRng>(
    initiator_share: &[u8; CPACE_SHARE_LEN],
    initiator_static_pub: &[u8; 32],
    local_static_pub: [u8; 32],
    session_id: &[u8],
    rng: &mut R,
) -> Result<([u8; CPACE_SHARE_LEN], PairingSecrets), ProtoError> {
    let (yb, output) = CpaceResponder::<LanKvmCpaceSuite>::respond(
        initiator_share,
        DIRECT_SECRET_LABEL,
        DIRECT_CHANNEL_ID,
        session_id,
        initiator_static_pub,
        &local_static_pub,
        CpaceMode::InitiatorResponder,
        rng,
    )
    .map_err(|_| ProtoError::Pairing)?;
    if yb.len() != CPACE_SHARE_LEN {
        return Err(ProtoError::Pairing);
    }
    let mut share = [0u8; CPACE_SHARE_LEN];
    share.copy_from_slice(&yb);
    let secrets = derive_pairing_secrets(
        output.isk.as_bytes(),
        initiator_static_pub,
        &local_static_pub,
    );
    Ok((share, secrets))
}

/// Builds a 36-byte opaque `PairedBeacon` authenticated with BLAKE2s-128.
pub fn build_paired_beacon(
    beacon_key: &[u8; BEACON_KEY_LEN],
    unix_secs: u64,
    input_port: u16,
    flags: u16,
    nonce: [u8; 8],
) -> PairedBeacon {
    let epoch_bucket = (unix_secs / BEACON_EPOCH_SECS) as u32;
    let mut pkt = PairedBeacon {
        header: FrameHeader::new(MSG_PAIRED_BEACON),
        epoch_bucket: epoch_bucket.into(),
        input_port: input_port.into(),
        flags: flags.into(),
        nonce,
        hmac_tag: [0u8; 16],
    };
    let tag = compute_beacon_tag(beacon_key, &pkt.as_bytes()[..20]);
    pkt.hmac_tag = tag;
    pkt
}

/// Verifies a received 36-byte `PairedBeacon` allowing +/- 1 epoch bucket (30 s) clock drift.
pub fn verify_paired_beacon(
    beacon_key: &[u8; BEACON_KEY_LEN],
    now_unix_secs: u64,
    packet: &[u8],
) -> Option<PairedBeacon> {
    let beacon = PairedBeacon::ref_from_bytes(packet).ok()?;
    if !beacon.header.is_valid(MSG_PAIRED_BEACON) {
        return None;
    }
    let now_bucket = (now_unix_secs / BEACON_EPOCH_SECS) as u32;
    let pkt_bucket = beacon.epoch_bucket.get();
    let drift = now_bucket.abs_diff(pkt_bucket);
    if drift > 1 {
        return None;
    }
    let expected = compute_beacon_tag(beacon_key, &packet[..20]);
    if crate::noise::verify_tag_ct(&expected, &beacon.hmac_tag) {
        Some(*beacon)
    } else {
        None
    }
}

fn compute_beacon_tag(beacon_key: &[u8; BEACON_KEY_LEN], prefix: &[u8]) -> [u8; 16] {
    let mut mac = match Blake2sMac128::new_from_slice(beacon_key) {
        Ok(m) => m,
        Err(_) => return [0u8; 16],
    };
    Update::update(&mut mac, prefix);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&bytes);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_and_beacon_verification() {
        assert_eq!(&pin_from_random(42), b"000042");
        assert_eq!(validate_pin(b"123456"), Ok(*b"123456"));
        assert!(validate_pin(b"12345").is_err());
        assert!(validate_pin(b"12a456").is_err());

        let key = derive_beacon_key(&[0xAB; PSK_LEN]);
        let beacon = build_paired_beacon(&key, 1_700_000_000, 24810, 1, [9; 8]);
        assert_eq!(beacon.as_bytes().len(), 36);
        assert!(verify_paired_beacon(&key, 1_700_000_010, beacon.as_bytes()).is_some());
        assert!(verify_paired_beacon(&key, 1_700_000_120, beacon.as_bytes()).is_none());

        let wrong_key = derive_beacon_key(&[0xCD; PSK_LEN]);
        assert!(verify_paired_beacon(&wrong_key, 1_700_000_000, beacon.as_bytes()).is_none());
    }

    #[test]
    fn direct_accept_pairing_derives_matching_sas_and_psk() {
        struct TestRng(u64);
        impl rand_core::TryRng for TestRng {
            type Error = core::convert::Infallible;
            fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
                Ok(self.try_next_u64()? as u32)
            }
            fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
                // SplitMix64 deterministic test PRNG (test-only).
                self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = self.0;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                Ok(z ^ (z >> 31))
            }
            fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
                for chunk in dest.chunks_mut(8) {
                    let b = self.try_next_u64()?.to_le_bytes();
                    chunk.copy_from_slice(&b[..chunk.len()]);
                }
                Ok(())
            }
        }
        impl rand_core::TryCryptoRng for TestRng {}

        let mut rng_i = TestRng(1001);
        let mut rng_r = TestRng(2002);
        let init_pub = [0x11u8; 32];
        let resp_pub = [0x22u8; 32];
        let sid = b"0123456789abcdef";

        let (ya, init) = match start_direct_pairing(sid, init_pub, &mut rng_i) {
            Ok(v) => v,
            Err(e) => panic!("start_direct_pairing failed: {e}"),
        };
        let (yb, resp_sec) = match respond_direct_pairing(&ya, &init_pub, resp_pub, sid, &mut rng_r) {
            Ok(v) => v,
            Err(e) => panic!("respond_direct_pairing failed: {e}"),
        };
        let init_sec = match init.finish(&yb, resp_pub) {
            Ok(v) => v,
            Err(e) => panic!("finish failed: {e}"),
        };

        assert_eq!(init_sec.noise_psk, resp_sec.noise_psk);
        assert_eq!(init_sec.sas_code, resp_sec.sas_code);
        assert_eq!(init_sec.beacon_key, resp_sec.beacon_key);
    }
}
