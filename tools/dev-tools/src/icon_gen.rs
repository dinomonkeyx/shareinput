//! Pure-Rust supersampled brand icon generator for **shareinput** (zero external crates).
//!
//! Generates:
//! - `assets/shareinput.svg` — scalable vector source
//! - `assets/shareinput-16.png` .. `assets/shareinput.png` (256×256) — crisp RGBA PNGs
//! - `assets/shareinput.ico` — multi-resolution Windows ICO (16, 24, 32, 48, 64, 256 px PNG entries)
//!
//! Visual design: dark obsidian-navy rounded squircle with an indigo→cyan gradient border,
//! two paired wide-aspect desktop monitor panels side-by-side across a luminous seam, and a
//! bold angled mouse-cursor pointer crossing cleanly from the left display onto the right display.

use std::fs;
use std::path::Path;

#[derive(Clone, Copy)]
struct Rgba {
    r: f32,
    g: f32,
    b: f32,
    a: f32,
}

impl Rgba {
    const TRANSPARENT: Self = Self { r: 0.0, g: 0.0, b: 0.0, a: 0.0 };

    fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self {
            r: r as f32 / 255.0,
            g: g as f32 / 255.0,
            b: b as f32 / 255.0,
            a: 1.0,
        }
    }

    fn with_alpha(mut self, a: f32) -> Self {
        self.a = a.clamp(0.0, 1.0);
        self
    }

    fn lerp(self, other: Self, t: f32) -> Self {
        let t = t.clamp(0.0, 1.0);
        Self {
            r: self.r + (other.r - self.r) * t,
            g: self.g + (other.g - self.g) * t,
            b: self.b + (other.b - self.b) * t,
            a: self.a + (other.a - self.a) * t,
        }
    }

    /// Porter-Duff `src OVER dst` (non-premultiplied inputs).
    fn over(src: Self, dst: Self) -> Self {
        let out_a = src.a + dst.a * (1.0 - src.a);
        if out_a <= 1e-6 {
            return Self::TRANSPARENT;
        }
        Self {
            r: (src.r * src.a + dst.r * dst.a * (1.0 - src.a)) / out_a,
            g: (src.g * src.a + dst.g * dst.a * (1.0 - src.a)) / out_a,
            b: (src.b * src.a + dst.b * dst.a * (1.0 - src.a)) / out_a,
            a: out_a,
        }
    }
}

/// Signed distance to an axis-aligned rounded rectangle centered at `(cx, cy)`.
fn sd_rounded_box(px: f32, py: f32, cx: f32, cy: f32, hw: f32, hh: f32, r: f32) -> f32 {
    let qx = (px - cx).abs() - hw + r;
    let qy = (py - cy).abs() - hh + r;
    let out_x = qx.max(0.0);
    let out_y = qy.max(0.0);
    let outside = (out_x * out_x + out_y * out_y).sqrt();
    let inside = qx.max(qy).min(0.0);
    outside + inside - r
}

/// Signed distance to a line segment from `(ax, ay)` to `(bx, by)`.
fn sd_segment(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let pax = px - ax;
    let pay = py - ay;
    let bax = bx - ax;
    let bay = by - ay;
    let h = ((pax * bax + pay * bay) / (bax * bax + bay * bay)).clamp(0.0, 1.0);
    let dx = pax - bax * h;
    let dy = pay - bay * h;
    (dx * dx + dy * dy).sqrt()
}

/// Signed distance to an arbitrary simple polygon (negative inside, positive outside).
fn sd_polygon(px: f32, py: f32, verts: &[(f32, f32)]) -> f32 {
    let n = verts.len();
    let mut d_sq = (px - verts[0].0).powi(2) + (py - verts[0].1).powi(2);
    let mut inside = false;
    let mut j = n - 1;
    for i in 0..n {
        let (ix, iy) = verts[i];
        let (jx, jy) = verts[j];
        let ex = jx - ix;
        let ey = jy - iy;
        let wx = px - ix;
        let wy = py - iy;
        let denom = ex * ex + ey * ey;
        let t = if denom > 1e-8 {
            ((wx * ex + wy * ey) / denom).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let bx = wx - ex * t;
        let by = wy - ey * t;
        d_sq = d_sq.min(bx * bx + by * by);

        let cond_y = (iy > py) != (jy > py);
        if cond_y {
            let x_int = ix + (py - iy) * (jx - ix) / (jy - iy);
            if px < x_int {
                inside = !inside;
            }
        }
        j = i;
    }
    let d = d_sq.sqrt();
    if inside { -d } else { d }
}

/// Classic crisp mouse cursor polygon crossing cleanly from the left display across the seam.
const CURSOR_VERTS: &[(f32, f32)] = &[
    (0.455, 0.355), // tip (crossing the seam)
    (0.455, 0.680), // bottom-left corner
    (0.528, 0.610), // inner notch
    (0.582, 0.720), // tail bottom-left
    (0.638, 0.694), // tail bottom-right
    (0.582, 0.584), // inner notch right
    (0.682, 0.584), // right wing tip
];

/// Evaluates the **shareinput** icon in normalized coordinates `[0.0, 1.0] x [0.0, 1.0]`.
fn sample_icon(x: f32, y: f32, aa: f32) -> Rgba {
    let cov = |d: f32| (0.5 - d / aa).clamp(0.0, 1.0);
    let mut col = Rgba::TRANSPARENT;

    // 1. Outer squircle background (obsidian navy gradient + subtle cyan glow)
    let outer_d = sd_rounded_box(x, y, 0.5, 0.5, 0.465, 0.465, 0.215);
    let outer_a = cov(outer_d);
    if outer_a > 0.0 {
        let diag = ((x * 0.65 + y * 0.75) / 1.4).clamp(0.0, 1.0);
        let mut bg = Rgba::rgb(10, 17, 36).lerp(Rgba::rgb(15, 34, 66), diag);

        // Ambient radial cyan glow centered behind the seam
        let gd = ((x - 0.50).powi(2) + (y - 0.48).powi(2)).sqrt();
        let glow = (1.0 - (gd / 0.46)).clamp(0.0, 1.0).powi(2) * 0.42;
        bg = Rgba::over(Rgba::rgb(56, 189, 248).with_alpha(glow), bg);

        // Indigo -> electric cyan gradient border stroke
        let inner_d = outer_d + 0.028;
        let rim_a = cov(outer_d) * (1.0 - cov(inner_d));
        let rim_col = Rgba::rgb(129, 140, 248).lerp(Rgba::rgb(34, 211, 238), x.clamp(0.0, 1.0));
        bg = Rgba::over(rim_col.with_alpha(rim_a * 0.95), bg);

        col = Rgba::over(bg.with_alpha(outer_a), col);
    }

    // 2. Twin wide-aspect desktop monitor panels (clipped nicely inside outer squircle)
    // Left monitor (indigo display)
    let l_cx = 0.300;
    let l_cy = 0.465;
    let m_hw = 0.175;
    let m_hh = 0.165;
    let m_r = 0.044;
    let left_d = sd_rounded_box(x, y, l_cx, l_cy, m_hw, m_hh, m_r);
    let left_a = cov(left_d);
    if left_a > 0.0 {
        let t = ((y - (l_cy - m_hh)) / (2.0 * m_hh)).clamp(0.0, 1.0);
        let fill = Rgba::rgb(42, 48, 118).lerp(Rgba::rgb(26, 33, 78), t);
        col = Rgba::over(fill.with_alpha(left_a), col);
        // Subtle window titlebar strip inside left monitor
        let bar_d = sd_rounded_box(x, y, l_cx, l_cy - 0.098, m_hw - 0.036, 0.022, 0.011);
        col = Rgba::over(Rgba::rgb(129, 140, 248).with_alpha(cov(bar_d) * 0.38), col);
        // Crisp border
        let border_a = cov(left_d) * (1.0 - cov(left_d + 0.026));
        col = Rgba::over(Rgba::rgb(129, 140, 248).with_alpha(border_a), col);
    }

    // Right monitor (electric cyan display)
    let r_cx = 0.700;
    let r_cy = 0.465;
    let right_d = sd_rounded_box(x, y, r_cx, r_cy, m_hw, m_hh, m_r);
    let right_a = cov(right_d);
    if right_a > 0.0 {
        let t = ((y - (r_cy - m_hh)) / (2.0 * m_hh)).clamp(0.0, 1.0);
        let fill = Rgba::rgb(14, 78, 118).lerp(Rgba::rgb(11, 46, 78), t);
        col = Rgba::over(fill.with_alpha(right_a), col);
        // Subtle window titlebar strip inside right monitor
        let bar_d = sd_rounded_box(x, y, r_cx, r_cy - 0.098, m_hw - 0.036, 0.022, 0.011);
        col = Rgba::over(Rgba::rgb(56, 189, 248).with_alpha(cov(bar_d) * 0.42), col);
        // Crisp border
        let border_a = cov(right_d) * (1.0 - cov(right_d + 0.026));
        col = Rgba::over(Rgba::rgb(56, 189, 248).with_alpha(border_a), col);
    }

    // 3. Minimal desktop monitor stands (neck + base bar)
    let neck_l = sd_rounded_box(x, y, l_cx, 0.665, 0.024, 0.038, 0.008);
    let base_l = sd_rounded_box(x, y, l_cx, 0.710, 0.088, 0.019, 0.012);
    let stand_l = neck_l.min(base_l);
    col = Rgba::over(Rgba::rgb(129, 140, 248).with_alpha(cov(stand_l) * 0.90), col);

    let neck_r = sd_rounded_box(x, y, r_cx, 0.665, 0.024, 0.038, 0.008);
    let base_r = sd_rounded_box(x, y, r_cx, 0.710, 0.088, 0.019, 0.012);
    let stand_r = neck_r.min(base_r);
    col = Rgba::over(Rgba::rgb(56, 189, 248).with_alpha(cov(stand_r) * 0.90), col);

    // 4. Luminous vertical seam energy bar + subtle motion trails
    let seam_d = sd_rounded_box(x, y, 0.500, 0.465, 0.011, 0.195, 0.010);
    let seam_glow = (1.0 - (seam_d.max(0.0) / 0.070)).clamp(0.0, 1.0).powi(2) * 0.60;
    col = Rgba::over(Rgba::rgb(56, 189, 248).with_alpha(seam_glow), col);
    col = Rgba::over(Rgba::rgb(224, 242, 254).with_alpha(cov(seam_d) * 0.92), col);

    // Motion streak lines crossing the left monitor toward the cursor tip
    let t1 = sd_segment(x, y, 0.215, 0.440, 0.375, 0.440) - 0.015;
    let t2 = sd_segment(x, y, 0.265, 0.505, 0.375, 0.505) - 0.013;
    let trail_fade = ((x - 0.20) / 0.20).clamp(0.0, 1.0);
    col = Rgba::over(Rgba::rgb(165, 243, 252).with_alpha(cov(t1) * 0.55 * trail_fade), col);
    col = Rgba::over(Rgba::rgb(129, 140, 248).with_alpha(cov(t2) * 0.50 * trail_fade), col);

    // 5. Bold mouse-cursor pointer bridging seamlessly across the twin-monitor seam
    let cur_d = sd_polygon(x, y, CURSOR_VERTS);
    // Soft dark drop shadow
    let sh_d = sd_polygon(x - 0.014, y - 0.022, CURSOR_VERTS) - 0.012;
    col = Rgba::over(Rgba::rgb(4, 9, 24).with_alpha(cov(sh_d) * 0.65), col);
    // Thick high-contrast dark outline around cursor so it pops on bright & dark regions
    let out_cur_d = cur_d - 0.024;
    col = Rgba::over(Rgba::rgb(9, 16, 36).with_alpha(cov(out_cur_d)), col);
    // Crisp luminous white->ice-cyan cursor body
    let cur_a = cov(cur_d);
    if cur_a > 0.0 {
        let g = ((y - 0.30) / 0.48).clamp(0.0, 1.0);
        let ccol = Rgba::rgb(255, 255, 255).lerp(Rgba::rgb(186, 230, 253), g);
        col = Rgba::over(ccol.with_alpha(cur_a), col);
    }

    col
}

/// Renders an anti-aliased RGBA buffer of size `size × size` (4×4 supersampled for crisp edges).
pub fn render_rgba(size: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity((size * size * 4) as usize);
    let samples = if size <= 64 { 4u32 } else { 2u32 };
    let inv = 1.0 / (size as f32);
    let aa = (if size <= 24 { 1.10 } else { 1.05 }) * inv;
    let s_inv = 1.0 / (samples as f32);
    let total_inv = 1.0 / ((samples * samples) as f32);

    for py in 0..size {
        for px in 0..size {
            let mut pr = 0.0f32;
            let mut pg = 0.0f32;
            let mut pb = 0.0f32;
            let mut pa = 0.0f32;
            for sy in 0..samples {
                for sx in 0..samples {
                    let u = (px as f32 + (sx as f32 + 0.5) * s_inv) * inv;
                    let v = (py as f32 + (sy as f32 + 0.5) * s_inv) * inv;
                    let c = sample_icon(u, v, aa);
                    pr += c.r * c.a;
                    pg += c.g * c.a;
                    pb += c.b * c.a;
                    pa += c.a;
                }
            }
            pr *= total_inv;
            pg *= total_inv;
            pb *= total_inv;
            pa *= total_inv;
            let (r, g, b) = if pa > 1e-6 {
                ((pr / pa).clamp(0.0, 1.0), (pg / pa).clamp(0.0, 1.0), (pb / pa).clamp(0.0, 1.0))
            } else {
                (0.0, 0.0, 0.0)
            };
            out.push((r * 255.0).round() as u8);
            out.push((g * 255.0).round() as u8);
            out.push((b * 255.0).round() as u8);
            out.push((pa.clamp(0.0, 1.0) * 255.0).round() as u8);
        }
    }
    out
}

// ---- Minimal pure-Rust PNG encoder (zlib stored blocks, 100% spec-compliant) ----

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn adler32(bytes: &[u8]) -> u32 {
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &x in bytes {
        a = (a + x as u32) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

fn zlib_stored(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + (raw.len() / 65535 + 1) * 5 + 6);
    out.push(0x78);
    out.push(0x01);

    let mut off = 0usize;
    while off < raw.len() || raw.is_empty() {
        let end = (off + 65535).min(raw.len());
        let chunk = &raw[off..end];
        let is_final = end == raw.len();
        out.push(if is_final { 0x01 } else { 0x00 });
        let len = chunk.len() as u16;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(chunk);
        off = end;
        if is_final {
            break;
        }
    }
    out.extend_from_slice(&adler32(raw).to_be_bytes());
    out
}

fn png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let crc_start = out.len();
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let crc = crc32(&out[crc_start..]);
    out.extend_from_slice(&crc.to_be_bytes());
}

fn encode_png_rgba(size: u32, rgba: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&size.to_be_bytes());
    ihdr[4..8].copy_from_slice(&size.to_be_bytes());
    ihdr[8] = 8;
    ihdr[9] = 6;
    png_chunk(&mut out, b"IHDR", &ihdr);

    let row_bytes = (size * 4) as usize;
    let mut scanlines = Vec::with_capacity((row_bytes + 1) * size as usize);
    for y in 0..size as usize {
        scanlines.push(0);
        scanlines.extend_from_slice(&rgba[y * row_bytes..(y + 1) * row_bytes]);
    }
    let idat = zlib_stored(&scanlines);
    png_chunk(&mut out, b"IDAT", &idat);
    png_chunk(&mut out, b"IEND", &[]);
    out
}

fn encode_ico(entries: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let count = entries.len() as u16;
    let mut out = Vec::new();
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());

    let mut offset = 6 + 16 * entries.len();
    for (size, png) in entries {
        let dim = if *size >= 256 { 0u8 } else { *size as u8 };
        out.push(dim);
        out.push(dim);
        out.push(0);
        out.push(0);
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&32u16.to_le_bytes());
        out.extend_from_slice(&(png.len() as u32).to_le_bytes());
        out.extend_from_slice(&(offset as u32).to_le_bytes());
        offset += png.len();
    }
    for (_, png) in entries {
        out.extend_from_slice(png);
    }
    out
}

fn build_svg() -> &'static str {
    r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" width="256" height="256">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#0A1124"/>
      <stop offset="100%" stop-color="#0F2242"/>
    </linearGradient>
    <linearGradient id="rim" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0%" stop-color="#818CF8"/>
      <stop offset="100%" stop-color="#22D3EE"/>
    </linearGradient>
    <linearGradient id="leftScreen" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#2A3076"/>
      <stop offset="100%" stop-color="#1A214E"/>
    </linearGradient>
    <linearGradient id="rightScreen" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#0E4E76"/>
      <stop offset="100%" stop-color="#0B2E4E"/>
    </linearGradient>
    <linearGradient id="curGrad" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#FFFFFF"/>
      <stop offset="100%" stop-color="#BAE6FD"/>
    </linearGradient>
    <radialGradient id="seamGlow" cx="50%" cy="48%" r="46%">
      <stop offset="0%" stop-color="#38BDF8" stop-opacity="0.42"/>
      <stop offset="100%" stop-color="#38BDF8" stop-opacity="0"/>
    </radialGradient>
  </defs>

  <!-- Outer rounded squircle -->
  <rect x="9" y="9" width="238" height="238" rx="55" fill="url(#bg)" stroke="url(#rim)" stroke-width="7.2"/>
  <rect x="13" y="13" width="230" height="230" rx="51" fill="url(#seamGlow)"/>

  <!-- Left desktop monitor -->
  <rect x="32" y="76.8" width="89.6" height="84.5" rx="11.3" fill="url(#leftScreen)" stroke="#818CF8" stroke-width="6.6"/>
  <rect x="41.2" y="88.3" width="71.2" height="11.3" rx="5.6" fill="#818CF8" opacity="0.38"/>
  <rect x="70.7" y="160.5" width="12.3" height="19.5" rx="2.5" fill="#818CF8" opacity="0.9"/>
  <rect x="54.3" y="176.9" width="45" height="9.7" rx="4.8" fill="#818CF8" opacity="0.9"/>

  <!-- Right desktop monitor -->
  <rect x="134.4" y="76.8" width="89.6" height="84.5" rx="11.3" fill="url(#rightScreen)" stroke="#38BDF8" stroke-width="6.6"/>
  <rect x="143.6" y="88.3" width="71.2" height="11.3" rx="5.6" fill="#38BDF8" opacity="0.42"/>
  <rect x="173.1" y="160.5" width="12.3" height="19.5" rx="2.5" fill="#38BDF8" opacity="0.9"/>
  <rect x="156.7" y="176.9" width="45" height="9.7" rx="4.8" fill="#38BDF8" opacity="0.9"/>

  <!-- Luminous seam -->
  <rect x="125.2" y="69.1" width="5.6" height="99.8" rx="2.8" fill="#E0F2FE" opacity="0.92"/>

  <!-- Speed trails -->
  <line x1="55" y1="112.6" x2="96" y2="112.6" stroke="#A5F3FC" stroke-width="7.7" stroke-linecap="round" opacity="0.52"/>
  <line x1="68" y1="129.3" x2="96" y2="129.3" stroke="#818CF8" stroke-width="6.6" stroke-linecap="round" opacity="0.48"/>

  <!-- Mouse cursor bridging across the twin-monitor seam -->
  <polygon points="120.1,96.5 120.1,179.7 138.8,161.8 152.6,189.9 166.9,183.3 152.6,155.1 178.2,155.1"
           fill="#040918" opacity="0.65"/>
  <polygon points="116.5,90.9 116.5,174.1 135.2,156.2 149.0,184.3 163.3,177.7 149.0,149.5 174.6,149.5"
           fill="url(#curGrad)" stroke="#091024" stroke-width="9.5" stroke-linejoin="round" paint-order="stroke"/>
</svg>
"##
}

pub fn generate_all(root: &Path) -> Result<(), String> {
    let assets_dir = root.join("assets");
    fs::create_dir_all(&assets_dir)
        .map_err(|e| format!("failed to create {}: {e}", assets_dir.display()))?;

    let svg_path = assets_dir.join("shareinput.svg");
    fs::write(&svg_path, build_svg()).map_err(|e| format!("failed to write svg: {e}"))?;
    println!("wrote {}", svg_path.display());

    let ico_sizes = [16u32, 24, 32, 48, 64, 256];
    let mut ico_entries = Vec::with_capacity(ico_sizes.len());

    for &sz in &ico_sizes {
        let rgba = render_rgba(sz);
        let png = encode_png_rgba(sz, &rgba);
        if matches!(sz, 16 | 32 | 64 | 256) {
            let png_name = if sz == 256 {
                "shareinput.png".to_owned()
            } else {
                format!("shareinput-{sz}.png")
            };
            let path = assets_dir.join(png_name);
            fs::write(&path, &png).map_err(|e| format!("failed to write {}: {e}", path.display()))?;
            println!("wrote {} ({} bytes)", path.display(), png.len());
        }
        ico_entries.push((sz, png));
    }

    let ico = encode_ico(&ico_entries);
    let ico_path = assets_dir.join("shareinput.ico");
    fs::write(&ico_path, &ico).map_err(|e| format!("failed to write ico: {e}"))?;
    println!("wrote {} ({} bytes)", ico_path.display(), ico.len());

    Ok(())
}
