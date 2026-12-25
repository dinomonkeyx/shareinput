//! Cross-OS clipboard wire protocol, 3-tier transfer policy, and format normalizers.
//!
//! * **Tier A (Micro Eager):** `<= 16 KiB` plain UTF-8 text (inline immediate send).
//! * **Tier B (Edge Prefetch):** `16 KiB..=2 MiB` (offer metadata immediately, fetch on edge cross).
//! * **Tier C (Lazy Stream):** `> 2 MiB` up to `32 MiB` (offer metadata only, stream on Paste).
//! * Plaintext chunks are capped at `60 KiB` so Noise AEAD framing stays well under `65535` bytes.

use serde::{Deserialize, Serialize};
use std::string::String;
use std::vec::Vec;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Tier A threshold: inline eager push for tiny text copies.
pub const TIER_A_MAX_BYTES: usize = 16 * 1024;
/// Tier B threshold: prefetch on cursor edge crossing.
pub const TIER_B_MAX_BYTES: usize = 2 * 1024 * 1024;
/// Tier C ceiling: configurable maximum streamed clipboard object.
pub const TIER_C_MAX_BYTES: usize = 32 * 1024 * 1024;
/// Maximum plaintext bytes per Noise-framed clipboard chunk (fits under 65535 B Noise limit).
pub const MAX_CHUNK_PLAIN_BYTES: usize = 60 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClipMime {
    TextUtf8,
    HtmlUtf8,
    ImagePng,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClipboardTier {
    /// `<= 16 KiB` text: send inline immediately.
    MicroEager,
    /// `16 KiB..=2 MiB`: advertise offer, prefetch on edge cross.
    EdgePrefetch,
    /// `> 2 MiB`: advertise offer, stream 60 KiB chunks lazily on paste.
    LazyStream,
}

impl ClipboardTier {
    /// Classifies a clipboard payload into its transfer tier.
    #[inline]
    pub const fn classify(uncompressed_len: usize, mime: ClipMime) -> Option<Self> {
        if uncompressed_len > TIER_C_MAX_BYTES {
            return None;
        }
        if matches!(mime, ClipMime::TextUtf8) && uncompressed_len <= TIER_A_MAX_BYTES {
            Some(Self::MicroEager)
        } else if uncompressed_len <= TIER_B_MAX_BYTES {
            Some(Self::EdgePrefetch)
        } else {
            Some(Self::LazyStream)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormatMeta {
    pub mime: ClipMime,
    pub uncompressed_len: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ClipboardSecretBytes {
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClipboardMsg {
    /// Sent immediately on local copy (metadata only, ~120 B unless Tier A inline).
    Offer {
        offer_id: u64,
        content_hash: [u8; 32],
        formats: Vec<FormatMeta>,
        /// Tier A (`<= 16 KiB` text): inline payload to avoid extra RTT.
        inline_payload: Option<Vec<u8>>,
        /// Optional compression flag when caller compresses `inline_payload`.
        compressed: bool,
    },
    /// Sent by remote peer on cursor entry (Tier B) or Paste (Tier C).
    Request { offer_id: u64, mime: ClipMime },
    /// Streamed in `<= 60 KiB` plaintext chunks inside authenticated frames.
    Chunk {
        offer_id: u64,
        mime: ClipMime,
        chunk_idx: u32,
        total_chunks: u32,
        compressed: bool,
        data: Vec<u8>,
    },
    /// Aborts an in-flight Tier B/C stream if a newer copy supersedes it.
    Cancel { offer_id: u64 },
}

/// Normalizes line endings for cross-OS clipboard text (`\r\n` on Windows, `\n` on Unix).
pub fn normalize_line_endings(input: &str, to_crlf: bool) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_cr = false;
    for ch in input.chars() {
        if ch == '\r' {
            prev_cr = true;
            if to_crlf {
                out.push_str("\r\n");
            } else {
                out.push('\n');
            }
        } else if ch == '\n' {
            if !prev_cr {
                if to_crlf {
                    out.push_str("\r\n");
                } else {
                    out.push('\n');
                }
            }
            prev_cr = false;
        } else {
            prev_cr = false;
            out.push(ch);
        }
    }
    out
}

/// Strips Windows `CF_HTML` framing headers (`Version:0.9`, `StartHTML:...`) leaving canonical HTML.
pub fn strip_cf_html_header(cf_html: &str) -> &str {
    if !cf_html.starts_with("Version:") {
        return cf_html;
    }
    if let Some(pos) = cf_html.find("<html") {
        return &cf_html[pos..];
    }
    if let Some(pos) = cf_html.find("<HTML") {
        return &cf_html[pos..];
    }
    if let Some(pos) = cf_html.find("\r\n\r\n") {
        return &cf_html[pos + 4..];
    }
    cf_html
}

/// Wraps canonical HTML fragment with a valid Windows `CF_HTML` header.
pub fn wrap_cf_html_header(html: &str) -> String {
    const HEADER_TEMPLATE_LEN: usize = 105;
    let prefix = "<html><body><!--StartFragment-->";
    let suffix = "<!--EndFragment--></body></html>";
    let start_html = HEADER_TEMPLATE_LEN;
    let start_frag = start_html + prefix.len();
    let end_frag = start_frag + html.len();
    let end_html = end_frag + suffix.len();
    std::format!(
        "Version:0.9\r\nStartHTML:{start_html:010}\r\nEndHTML:{end_html:010}\r\nStartFragment:{start_frag:010}\r\nEndFragment:{end_frag:010}\r\n{prefix}{html}{suffix}"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tier_classification_matches_spec() {
        assert_eq!(
            ClipboardTier::classify(1024, ClipMime::TextUtf8),
            Some(ClipboardTier::MicroEager)
        );
        assert_eq!(
            ClipboardTier::classify(TIER_A_MAX_BYTES, ClipMime::TextUtf8),
            Some(ClipboardTier::MicroEager)
        );
        assert_eq!(
            ClipboardTier::classify(TIER_A_MAX_BYTES + 1, ClipMime::TextUtf8),
            Some(ClipboardTier::EdgePrefetch)
        );
        assert_eq!(
            ClipboardTier::classify(512, ClipMime::ImagePng),
            Some(ClipboardTier::EdgePrefetch)
        );
        assert_eq!(
            ClipboardTier::classify(TIER_B_MAX_BYTES + 1, ClipMime::ImagePng),
            Some(ClipboardTier::LazyStream)
        );
        assert_eq!(
            ClipboardTier::classify(TIER_C_MAX_BYTES + 1, ClipMime::ImagePng),
            None
        );
    }

    #[test]
    fn line_endings_and_cf_html_round_trip() {
        assert_eq!(normalize_line_endings("a\r\nb\nc\rd", false), "a\nb\nc\nd");
        assert_eq!(normalize_line_endings("a\nb\r\nc", true), "a\r\nb\r\nc");

        let wrapped = wrap_cf_html_header("<b>hi</b>");
        assert!(wrapped.starts_with("Version:0.9\r\n"));
        assert!(strip_cf_html_header(&wrapped).contains("<b>hi</b>"));
    }
}
