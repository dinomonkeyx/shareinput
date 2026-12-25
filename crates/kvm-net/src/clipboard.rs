//! Isolated bulk clipboard helpers:
//! * 256-bit `BLAKE2s` content-hash echo suppression (`ClipboardDedup`)
//! * Input-aware airtime-yielding chunk pacer (`ClipboardPacer`)
//! * `60 KiB` chunking & reassembly (`chunk_payload`, `ClipboardReassembler`) with zeroization

use blake2::{Blake2s256, Digest};
use kvm_proto::clipboard::{ClipMime, ClipboardMsg, MAX_CHUNK_PLAIN_BYTES, TIER_C_MAX_BYTES};
use std::time::Duration;
use zeroize::Zeroize;

/// Computes a 256-bit `BLAKE2s` digest for clipboard echo suppression.
pub fn content_hash_256(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Blake2s256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Layer-2 echo suppressor tracking the last applied remote/local content hash.
#[derive(Default, Debug)]
pub struct ClipboardDedup {
    last_hash: Option<[u8; 32]>,
    last_offer_id: u64,
}

impl ClipboardDedup {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if `hash` is new (and records it), `false` if duplicate/echo.
    pub fn record_if_new(&mut self, hash: [u8; 32], offer_id: u64) -> bool {
        if self.last_hash == Some(hash) {
            return false;
        }
        self.last_hash = Some(hash);
        self.last_offer_id = offer_id;
        true
    }

    pub fn matches_last(&self, hash: &[u8; 32]) -> bool {
        self.last_hash.as_ref() == Some(hash)
    }

    pub fn last_offer_id(&self) -> u64 {
        self.last_offer_id
    }
}

/// Input-aware chunk pacer protecting `UDP 24810` Wi-Fi airtime from bulk clipboard copies.
#[derive(Clone, Copy, Debug)]
pub struct ClipboardPacer {
    /// Minimum pause when ECN-CE was recently observed on the input stream.
    pub ecn_yield: Duration,
    /// Minimum pause per `60 KiB` chunk on WLAN during active mouse/key input (~3 MiB/s).
    pub wlan_active_yield: Duration,
    /// Input activity recency window (`15 ms`).
    pub active_window_us: u64,
}

impl Default for ClipboardPacer {
    fn default() -> Self {
        Self {
            ecn_yield: Duration::from_millis(8),
            wlan_active_yield: Duration::from_millis(16),
            active_window_us: 15_000,
        }
    }
}

impl ClipboardPacer {
    /// Computes how long the bulk clipboard sender should yield before writing the next chunk.
    pub fn delay_before_chunk(
        &self,
        is_wireless: bool,
        jitter_us: u32,
        ecn_ce_recent: bool,
        now_mono_us: u64,
        last_input_tx_us: u64,
    ) -> Duration {
        // Wired LAN with low jitter: full line speed (zero added delay).
        if !is_wireless && jitter_us < 250 {
            return Duration::ZERO;
        }
        if ecn_ce_recent {
            return self.ecn_yield;
        }
        if last_input_tx_us > 0
            && now_mono_us.saturating_sub(last_input_tx_us) <= self.active_window_us
        {
            return self.wlan_active_yield;
        }
        Duration::ZERO
    }
}

/// Splits `payload` into `<= 60 KiB` plaintext `ClipboardMsg::Chunk` frames.
pub fn chunk_payload(offer_id: u64, mime: ClipMime, payload: &[u8]) -> Vec<ClipboardMsg> {
    if payload.is_empty() {
        return Vec::new();
    }
    let capped_len = payload.len().min(TIER_C_MAX_BYTES);
    let slice = &payload[..capped_len];
    let total_chunks = capped_len.div_ceil(MAX_CHUNK_PLAIN_BYTES) as u32;
    slice
        .chunks(MAX_CHUNK_PLAIN_BYTES)
        .enumerate()
        .map(|(idx, part)| ClipboardMsg::Chunk {
            offer_id,
            mime,
            chunk_idx: idx as u32,
            total_chunks,
            compressed: false,
            data: part.to_vec(),
        })
        .collect()
}

/// Reassembles streamed `ClipboardMsg::Chunk` frames with cancellation & memory zeroization.
#[derive(Default)]
pub struct ClipboardReassembler {
    offer_id: Option<u64>,
    mime: Option<ClipMime>,
    total_chunks: u32,
    received_chunks: u32,
    buffer: Vec<u8>,
}

impl Drop for ClipboardReassembler {
    fn drop(&mut self) {
        self.buffer.zeroize();
    }
}

impl ClipboardReassembler {
    pub fn cancel(&mut self, offer_id: u64) {
        if self.offer_id == Some(offer_id) {
            self.reset();
        }
    }

    pub fn reset(&mut self) {
        self.buffer.zeroize();
        self.buffer.clear();
        self.offer_id = None;
        self.mime = None;
        self.total_chunks = 0;
        self.received_chunks = 0;
    }

    /// Feeds a chunk; returns `Some((mime, bytes))` once the full object is assembled.
    pub fn push_chunk(&mut self, msg: ClipboardMsg) -> Option<(ClipMime, Vec<u8>)> {
        let ClipboardMsg::Chunk {
            offer_id,
            mime,
            chunk_idx,
            total_chunks,
            data,
            ..
        } = msg
        else {
            return None;
        };
        if total_chunks == 0 || data.len() > MAX_CHUNK_PLAIN_BYTES {
            return None;
        }
        if self.offer_id != Some(offer_id) {
            if chunk_idx != 0 {
                return None;
            }
            self.reset();
            self.offer_id = Some(offer_id);
            self.mime = Some(mime);
            self.total_chunks = total_chunks;
        }
        // Strict sequential check rejects duplicate or out-of-order chunk injection.
        if chunk_idx != self.received_chunks || total_chunks != self.total_chunks {
            return None;
        }
        if self.buffer.len().saturating_add(data.len()) > TIER_C_MAX_BYTES {
            self.reset();
            return None;
        }
        self.buffer.extend_from_slice(&data);
        self.received_chunks = self.received_chunks.saturating_add(1);
        if self.received_chunks >= self.total_chunks {
            let out_mime = self.mime.take().unwrap_or(mime);
            let out_bytes = std::mem::take(&mut self.buffer);
            self.reset();
            return Some((out_mime, out_bytes));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dedup_pacer_and_chunk_reassembly_work() {
        let h1 = content_hash_256(b"hello shareinput");
        let h2 = content_hash_256(b"different");
        let mut dedup = ClipboardDedup::new();
        assert!(dedup.record_if_new(h1, 1));
        assert!(!dedup.record_if_new(h1, 2));
        assert!(dedup.record_if_new(h2, 3));

        let pacer = ClipboardPacer::default();
        assert_eq!(pacer.delay_before_chunk(false, 100, false, 50_000, 49_000), Duration::ZERO);
        assert_eq!(pacer.delay_before_chunk(true, 900, true, 50_000, 49_000), Duration::from_millis(8));
        assert_eq!(pacer.delay_before_chunk(true, 900, false, 50_000, 40_000), Duration::from_millis(16));
        assert_eq!(pacer.delay_before_chunk(true, 900, false, 50_000, 10_000), Duration::ZERO);

        let payload = vec![0x42u8; MAX_CHUNK_PLAIN_BYTES * 2 + 123];
        let chunks = chunk_payload(7, ClipMime::ImagePng, &payload);
        assert_eq!(chunks.len(), 3);
        let mut reasm = ClipboardReassembler::default();
        // Out-of-order chunk #1 before #0 must be rejected.
        let ooo = chunks[1].clone();
        assert!(reasm.push_chunk(ooo).is_none());
        let mut done = None;
        for c in chunks {
            done = reasm.push_chunk(c);
        }
        let Some((mime, got)) = done else {
            return assert!(false, "expected complete reassembly");
        };
        assert_eq!(mime, ClipMime::ImagePng);
        assert_eq!(got, payload);
    }

    #[test]
    fn a_to_b_to_a_dedup_cycle_and_crlf_lf_hash_equivalence() {
        // Simulates PC1 & PC2 exchanging A -> B -> A with Windows CRLF vs Linux LF.
        let a_win = kvm_proto::clipboard::normalize_line_endings("line1\r\nline2", false);
        let a_lin = kvm_proto::clipboard::normalize_line_endings("line1\nline2", false);
        let h_a_win = content_hash_256(a_win.as_bytes());
        let h_a_lin = content_hash_256(a_lin.as_bytes());
        assert_eq!(h_a_win, h_a_lin, "CRLF and LF must hash identically");

        let h_b = content_hash_256(b"other text B");
        let mut pc1_tx = ClipboardDedup::new();
        let mut pc1_rx = ClipboardDedup::new();

        // PC1 copies A and sends.
        assert!(!pc1_tx.matches_last(&h_a_win));
        assert!(pc1_tx.record_if_new(h_a_win, 1));
        assert!(pc1_tx.matches_last(&h_a_win));

        // PC2 copies B and sends to PC1; PC1 advances BOTH rx and tx dedup.
        assert!(pc1_rx.record_if_new(h_b, 2));
        assert!(pc1_tx.record_if_new(h_b, 2));

        // PC1 copies A again -> MUST NOT be suppressed!
        assert!(!pc1_tx.matches_last(&h_a_win));
        assert!(pc1_tx.record_if_new(h_a_win, 3));
    }

    #[test]
    fn cancel_aborts_partial_stream_and_empty_produces_no_chunks() {
        assert!(chunk_payload(1, ClipMime::TextUtf8, &[]).is_empty());
        let payload = vec![0x11u8; MAX_CHUNK_PLAIN_BYTES * 2 + 5];
        let chunks = chunk_payload(42, ClipMime::TextUtf8, &payload);
        let mut reasm = ClipboardReassembler::default();
        assert!(reasm.push_chunk(chunks[0].clone()).is_none());
        reasm.cancel(99); // wrong offer_id must not clear
        assert!(reasm.push_chunk(chunks[1].clone()).is_none());
        reasm.cancel(42); // matching offer_id clears
        assert!(reasm.push_chunk(chunks[2].clone()).is_none());
    }
}
