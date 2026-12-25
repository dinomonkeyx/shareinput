//! Pure-Rust + OpenSSL PE Authenticode SHA-256 signer (zero external crates).
//!
//! Replaces the legacy Python helper (`sign-pe-authenticode.py`) so the entire
//! repository uses Rust end-to-end. Embeds a spec-compliant `WIN_CERTIFICATE`
//! (PKCS#7 SignedData with `SpcIndirectDataContent` OID `1.3.6.1.4.1.311.2.1.4`
//! and full certificate chain) into PE32/PE32+ executables and updates
//! `OptionalHeader.CheckSum` and `IMAGE_DIRECTORY_ENTRY_SECURITY`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

// ---- Minimal pure-Rust FIPS 180-4 SHA-256 ----

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, slot) in w.iter_mut().take(16).enumerate() {
            *slot = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len += data.len() as u64;
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                Self::compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let block: &[u8; 64] = data[..64].try_into().expect("slice len checked");
            Self::compress(&mut self.state, block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len * 8;
        self.update(&[0x80]);
        if self.buf_len > 56 {
            let pad = [0u8; 64];
            self.update(&pad[..64 - self.buf_len]);
        }
        let pad = [0u8; 56];
        self.update(&pad[..56 - self.buf_len]);
        self.update(&bit_len.to_be_bytes());
        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

// ---- Minimal DER helpers ----

fn der_len(n: usize) -> Vec<u8> {
    if n < 0x80 {
        return vec![n as u8];
    }
    let bytes = n.to_be_bytes();
    let first_nz = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len() - 1);
    let sig = &bytes[first_nz..];
    let mut out = Vec::with_capacity(1 + sig.len());
    out.push(0x80 | sig.len() as u8);
    out.extend_from_slice(sig);
    out
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let len = der_len(body.len());
    let mut out = Vec::with_capacity(1 + len.len() + body.len());
    out.push(tag);
    out.extend_from_slice(&len);
    out.extend_from_slice(body);
    out
}

fn der_oid(oid: &str) -> Result<Vec<u8>, String> {
    let parts: Vec<u64> = oid
        .split('.')
        .map(|s| s.parse::<u64>().map_err(|e| format!("invalid OID '{oid}': {e}")))
        .collect::<Result<_, _>>()?;
    if parts.len() < 2 {
        return Err(format!("OID too short: '{oid}'"));
    }
    let mut out = vec![(parts[0] * 40 + parts[1]) as u8];
    for &p in &parts[2..] {
        if p == 0 {
            out.push(0);
        } else {
            let mut enc = Vec::new();
            let mut v = p;
            while v > 0 {
                enc.push((v & 0x7F) as u8);
                v >>= 7;
            }
            for i in (0..enc.len()).rev() {
                out.push(enc[i] | if i > 0 { 0x80 } else { 0 });
            }
        }
    }
    Ok(der_tlv(0x06, &out))
}

fn concat(chunks: &[&[u8]]) -> Vec<u8> {
    let cap: usize = chunks.iter().map(|c| c.len()).sum();
    let mut out = Vec::with_capacity(cap);
    for c in chunks {
        out.extend_from_slice(c);
    }
    out
}

fn build_spc_indirect_data(pe_sha256: &[u8; 32]) -> Result<Vec<u8>, String> {
    // SpcPeImageData ::= SEQUENCE { flags BIT STRING, file [0] EXPLICIT SpcLink }
    let flags = der_tlv(0x03, &[0x00]);
    let spc_link_empty = der_tlv(0xA2, &der_tlv(0x80, &[]));
    let spc_file = der_tlv(0xA0, &spc_link_empty);
    let spc_pe_image_data = der_tlv(0x30, &concat(&[&flags, &spc_file]));
    let spc_oid = der_oid("1.3.6.1.4.1.311.2.1.15")?;
    let spc_attr = der_tlv(0x30, &concat(&[&spc_oid, &spc_pe_image_data]));

    // DigestInfo ::= SEQUENCE { AlgorithmIdentifier(sha256, NULL), digest OCTET STRING }
    let sha256_oid = der_oid("2.16.840.1.101.3.4.2.1")?;
    let null = der_tlv(0x05, &[]);
    let sha256_alg = der_tlv(0x30, &concat(&[&sha256_oid, &null]));
    let digest_octet = der_tlv(0x04, pe_sha256);
    let digest_info = der_tlv(0x30, &concat(&[&sha256_alg, &digest_octet]));

    Ok(der_tlv(0x30, &concat(&[&spc_attr, &digest_info])))
}

// ---- PE32 / PE32+ helpers ----

fn read_u16_le(data: &[u8], off: usize) -> Result<u16, String> {
    let b = data
        .get(off..off + 2)
        .ok_or_else(|| format!("PE truncated reading u16 at 0x{off:x}"))?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

fn read_u32_le(data: &[u8], off: usize) -> Result<u32, String> {
    let b = data
        .get(off..off + 4)
        .ok_or_else(|| format!("PE truncated reading u32 at 0x{off:x}"))?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn write_u32_le(data: &mut [u8], off: usize, v: u32) {
    data[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

struct PeOffsets {
    checksum_off: usize,
    cert_dir_off: usize,
}

fn pe_header_offsets(data: &[u8]) -> Result<PeOffsets, String> {
    if data.get(0..2) != Some(b"MZ") {
        return Err("Not a valid MZ/PE executable".to_owned());
    }
    let pe_off = read_u32_le(data, 0x3C)? as usize;
    if data.get(pe_off..pe_off + 4) != Some(b"PE\0\0") {
        return Err("Missing PE signature".to_owned());
    }
    let opt_off = pe_off + 24;
    let magic = read_u16_le(data, opt_off)?;
    let (checksum_off, num_dirs, cert_dir_off) = match magic {
        0x20B => (opt_off + 64, read_u32_le(data, opt_off + 108)?, opt_off + 112 + 4 * 8), // PE32+
        0x10B => (opt_off + 64, read_u32_le(data, opt_off + 92)?, opt_off + 96 + 4 * 8),   // PE32
        _ => return Err(format!("Unsupported PE optional header magic: 0x{magic:x}")),
    };
    if num_dirs <= 4 {
        return Err("PE missing DataDirectory[4] (SECURITY)".to_owned());
    }
    Ok(PeOffsets {
        checksum_off,
        cert_dir_off,
    })
}

fn compute_pe_authenticode_sha256(data: &[u8], off: &PeOffsets) -> Result<[u8; 32], String> {
    let sec_va = read_u32_le(data, off.cert_dir_off)? as usize;
    let sec_size = read_u32_le(data, off.cert_dir_off + 4)? as usize;
    let img = if sec_va > 0 && sec_size > 0 && sec_va + sec_size == data.len() {
        &data[..sec_va]
    } else {
        data
    };
    let mut h = Sha256::new();
    h.update(&img[..off.checksum_off]);
    h.update(&img[off.checksum_off + 4..off.cert_dir_off]);
    h.update(&img[off.cert_dir_off + 8..]);
    Ok(h.finalize())
}

fn compute_pe_checksum(data: &[u8], checksum_off: usize) -> u32 {
    let mut total: u64 = 0;
    let end = data.len();
    let mut i = 0;
    while i < end {
        if i == checksum_off || i == checksum_off + 2 {
            i += 2;
            continue;
        }
        let word = if i + 1 < end {
            u16::from_le_bytes([data[i], data[i + 1]]) as u64
        } else {
            data[i] as u64
        };
        total += word;
        total = (total & 0xFFFF_FFFF) + (total >> 32);
        i += 2;
    }
    total = (total & 0xFFFF) + (total >> 16);
    total = (total & 0xFFFF) + (total >> 16);
    total.wrapping_add(end as u64) as u32
}

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Result<Self, String> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("shareinput-sign-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).map_err(|e| format!("failed to create temp dir: {e}"))?;
        Ok(Self(dir))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn hex_prefix(bytes: &[u8], count: usize) -> String {
    bytes
        .iter()
        .take(count)
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub fn sign_pe(
    exe_path: &Path,
    cert_pem: &Path,
    key_pem: &Path,
    ca_pem: &Path,
) -> Result<(), String> {
    let mut raw = fs::read(exe_path)
        .map_err(|e| format!("failed to read {}: {e}", exe_path.display()))?;
    let off = pe_header_offsets(&raw)?;

    // Strip any prior trailing cert table before re-signing.
    let old_va = read_u32_le(&raw, off.cert_dir_off)? as usize;
    let old_sz = read_u32_le(&raw, off.cert_dir_off + 4)? as usize;
    if old_va > 0 && old_sz > 0 && old_va + old_sz == raw.len() {
        raw.truncate(old_va);
        write_u32_le(&mut raw, off.cert_dir_off, 0);
        write_u32_le(&mut raw, off.cert_dir_off + 4, 0);
    }

    // Align PE body to 8 bytes before appending WIN_CERTIFICATE.
    let pad_len = (8 - (raw.len() % 8)) % 8;
    raw.resize(raw.len() + pad_len, 0);

    let pe_hash = compute_pe_authenticode_sha256(&raw, &off)?;
    let spc_der = build_spc_indirect_data(&pe_hash)?;

    let td = TempDir::new()?;
    let spc_file = td.0.join("spc.der");
    let sig_file = td.0.join("sig.der");
    let verified_file = td.0.join("verified.der");
    fs::write(&spc_file, &spc_der).map_err(|e| format!("failed to write spc.der: {e}"))?;

    let sign_status = Command::new("openssl")
        .args([
            "cms", "-sign",
            "-binary", "-nodetach", "-nosmimecap",
            "-md", "sha256",
            "-econtent_type", "1.3.6.1.4.1.311.2.1.4",
            "-signer",
        ])
        .arg(cert_pem)
        .arg("-inkey")
        .arg(key_pem)
        .arg("-certfile")
        .arg(ca_pem)
        .arg("-in")
        .arg(&spc_file)
        .arg("-out")
        .arg(&sig_file)
        .args(["-outform", "DER"])
        .status()
        .map_err(|e| format!("failed to run openssl cms -sign: {e}"))?;
    if !sign_status.success() {
        return Err("openssl cms -sign failed".to_owned());
    }
    let pkcs7_der = fs::read(&sig_file).map_err(|e| format!("failed to read sig.der: {e}"))?;

    // Verify embedded CMS signature chains cleanly to our Root CA.
    // (`-purpose any` is required because the cert EKU is strictly Code Signing, not S/MIME.)
    let verify_out = Command::new("openssl")
        .args(["cms", "-verify", "-binary", "-inform", "DER", "-purpose", "any", "-in"])
        .arg(&sig_file)
        .arg("-CAfile")
        .arg(ca_pem)
        .arg("-out")
        .arg(&verified_file)
        .output()
        .map_err(|e| format!("failed to run openssl cms -verify: {e}"))?;
    if !verify_out.status.success() {
        return Err(format!(
            "openssl cms -verify failed: {}",
            String::from_utf8_lossy(&verify_out.stderr)
        ));
    }

    // Build 8-byte aligned WIN_CERTIFICATE (type 2 = WIN_CERT_TYPE_PKCS_SIGNED_DATA).
    let cert_entry_pad = (8 - ((8 + pkcs7_der.len()) % 8)) % 8;
    let dw_length = 8 + pkcs7_der.len() + cert_entry_pad;
    let sec_offset = raw.len();

    raw.reserve(dw_length);
    raw.extend_from_slice(&(dw_length as u32).to_le_bytes());
    raw.extend_from_slice(&0x0200u16.to_le_bytes()); // WIN_CERT_REVISION_2_0
    raw.extend_from_slice(&0x0002u16.to_le_bytes()); // WIN_CERT_TYPE_PKCS_SIGNED_DATA
    raw.extend_from_slice(&pkcs7_der);
    raw.resize(raw.len() + cert_entry_pad, 0);

    write_u32_le(&mut raw, off.cert_dir_off, sec_offset as u32);
    write_u32_le(&mut raw, off.cert_dir_off + 4, dw_length as u32);
    let checksum = compute_pe_checksum(&raw, off.checksum_off);
    write_u32_le(&mut raw, off.checksum_off, checksum);

    let tmp_name = format!(
        "{}.signed.tmp",
        exe_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("output.exe")
    );
    let tmp_out = exe_path.with_file_name(tmp_name);
    fs::write(&tmp_out, &raw).map_err(|e| format!("failed to write temp PE: {e}"))?;
    fs::rename(&tmp_out, exe_path).map_err(|e| format!("failed to replace PE: {e}"))?;

    let name = exe_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("?");
    println!(
        "signed {name}: sha256={}.. sec=({sec_offset}, {dw_length}) checksum=0x{checksum:08x} CMS=Verified",
        hex_prefix(&pe_hash, 8)
    );
    Ok(())
}

pub fn run_cli(root: &Path, args: &[String]) -> Result<(), String> {
    let cert = root.join("deploy/signing/shareinput-windows.crt");
    let key = root.join("deploy/signing/shareinput-windows.key");
    let ca = root.join("deploy/signing/shareinput-root-ca.crt");
    let targets: Vec<PathBuf> = if args.is_empty() {
        vec![
            root.join("release/ShareInput-1.0.0-windows-x86_64.exe"),
            root.join("release/ShareInput-1.0.0-windows-aarch64.exe"),
        ]
    } else {
        args.iter().map(PathBuf::from).collect()
    };
    for t in targets {
        if t.is_file() {
            sign_pe(&t, &cert, &key, &ca)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_abc() {
        let mut h = Sha256::new();
        h.update(b"abc");
        let digest = h.finalize();
        assert_eq!(
            hex_prefix(&digest, 32),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn spc_indirect_data_starts_with_sequence() {
        let spc = build_spc_indirect_data(&[0x11; 32]).unwrap();
        assert_eq!(spc[0], 0x30);
        assert!(spc.len() > 50);
    }
}
