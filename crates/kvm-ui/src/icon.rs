//! Crisp procedural vector icon renderer for **shareinput** (zero external crates).
//!
//! Renders the exact same dual-monitor + bridging-cursor brand icon as `assets/shareinput.svg`
//! and `assets/shareinput.ico` for both the notification tray (32×32) and window/dock (64×64).

use eframe::egui::IconData;
use tray_icon::Icon;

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

fn sd_rounded_box(px: f32, py: f32, cx: f32, cy: f32, hw: f32, hh: f32, r: f32) -> f32 {
    let qx = (px - cx).abs() - hw + r;
    let qy = (py - cy).abs() - hh + r;
    let out_x = qx.max(0.0);
    let out_y = qy.max(0.0);
    (out_x * out_x + out_y * out_y).sqrt() + qx.max(qy).min(0.0) - r
}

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
        if (iy > py) != (jy > py) {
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

const CURSOR_VERTS: &[(f32, f32)] = &[
    (0.455, 0.355),
    (0.455, 0.680),
    (0.528, 0.610),
    (0.582, 0.720),
    (0.638, 0.694),
    (0.582, 0.584),
    (0.682, 0.584),
];

fn sample_icon(x: f32, y: f32, aa: f32) -> Rgba {
    let cov = |d: f32| (0.5 - d / aa).clamp(0.0, 1.0);
    let mut col = Rgba::TRANSPARENT;

    // Outer squircle background
    let outer_d = sd_rounded_box(x, y, 0.5, 0.5, 0.465, 0.465, 0.215);
    let outer_a = cov(outer_d);
    if outer_a > 0.0 {
        let diag = ((x * 0.65 + y * 0.75) / 1.4).clamp(0.0, 1.0);
        let mut bg = Rgba::rgb(10, 17, 36).lerp(Rgba::rgb(15, 34, 66), diag);
        let gd = ((x - 0.50).powi(2) + (y - 0.48).powi(2)).sqrt();
        let glow = (1.0 - (gd / 0.46)).clamp(0.0, 1.0).powi(2) * 0.42;
        bg = Rgba::over(Rgba::rgb(56, 189, 248).with_alpha(glow), bg);
        let rim_a = cov(outer_d) * (1.0 - cov(outer_d + 0.028));
        let rim_col = Rgba::rgb(129, 140, 248).lerp(Rgba::rgb(34, 211, 238), x.clamp(0.0, 1.0));
        bg = Rgba::over(rim_col.with_alpha(rim_a * 0.95), bg);
        col = Rgba::over(bg.with_alpha(outer_a), col);
    }

    // Left monitor (indigo)
    let (l_cx, l_cy, m_hw, m_hh, m_r) = (0.300, 0.465, 0.175, 0.165, 0.044);
    let left_d = sd_rounded_box(x, y, l_cx, l_cy, m_hw, m_hh, m_r);
    let left_a = cov(left_d);
    if left_a > 0.0 {
        let t = ((y - (l_cy - m_hh)) / (2.0 * m_hh)).clamp(0.0, 1.0);
        col = Rgba::over(Rgba::rgb(42, 48, 118).lerp(Rgba::rgb(26, 33, 78), t).with_alpha(left_a), col);
        let bar_d = sd_rounded_box(x, y, l_cx, l_cy - 0.098, m_hw - 0.036, 0.022, 0.011);
        col = Rgba::over(Rgba::rgb(129, 140, 248).with_alpha(cov(bar_d) * 0.38), col);
        let border_a = cov(left_d) * (1.0 - cov(left_d + 0.026));
        col = Rgba::over(Rgba::rgb(129, 140, 248).with_alpha(border_a), col);
    }

    // Right monitor (electric cyan)
    let r_cx = 0.700;
    let right_d = sd_rounded_box(x, y, r_cx, l_cy, m_hw, m_hh, m_r);
    let right_a = cov(right_d);
    if right_a > 0.0 {
        let t = ((y - (l_cy - m_hh)) / (2.0 * m_hh)).clamp(0.0, 1.0);
        col = Rgba::over(Rgba::rgb(14, 78, 118).lerp(Rgba::rgb(11, 46, 78), t).with_alpha(right_a), col);
        let bar_d = sd_rounded_box(x, y, r_cx, l_cy - 0.098, m_hw - 0.036, 0.022, 0.011);
        col = Rgba::over(Rgba::rgb(56, 189, 248).with_alpha(cov(bar_d) * 0.42), col);
        let border_a = cov(right_d) * (1.0 - cov(right_d + 0.026));
        col = Rgba::over(Rgba::rgb(56, 189, 248).with_alpha(border_a), col);
    }

    // Monitor stands
    let stand_l = sd_rounded_box(x, y, l_cx, 0.665, 0.024, 0.038, 0.008)
        .min(sd_rounded_box(x, y, l_cx, 0.710, 0.088, 0.019, 0.012));
    col = Rgba::over(Rgba::rgb(129, 140, 248).with_alpha(cov(stand_l) * 0.90), col);
    let stand_r = sd_rounded_box(x, y, r_cx, 0.665, 0.024, 0.038, 0.008)
        .min(sd_rounded_box(x, y, r_cx, 0.710, 0.088, 0.019, 0.012));
    col = Rgba::over(Rgba::rgb(56, 189, 248).with_alpha(cov(stand_r) * 0.90), col);

    // Luminous seam + motion trails
    let seam_d = sd_rounded_box(x, y, 0.500, 0.465, 0.011, 0.195, 0.010);
    let seam_glow = (1.0 - (seam_d.max(0.0) / 0.070)).clamp(0.0, 1.0).powi(2) * 0.60;
    col = Rgba::over(Rgba::rgb(56, 189, 248).with_alpha(seam_glow), col);
    col = Rgba::over(Rgba::rgb(224, 242, 254).with_alpha(cov(seam_d) * 0.92), col);

    let t1 = sd_segment(x, y, 0.215, 0.440, 0.375, 0.440) - 0.015;
    let t2 = sd_segment(x, y, 0.265, 0.505, 0.375, 0.505) - 0.013;
    let fade = ((x - 0.20) / 0.20).clamp(0.0, 1.0);
    col = Rgba::over(Rgba::rgb(165, 243, 252).with_alpha(cov(t1) * 0.55 * fade), col);
    col = Rgba::over(Rgba::rgb(129, 140, 248).with_alpha(cov(t2) * 0.50 * fade), col);

    // Bridging mouse cursor
    let cur_d = sd_polygon(x, y, CURSOR_VERTS);
    let sh_d = sd_polygon(x - 0.014, y - 0.022, CURSOR_VERTS) - 0.012;
    col = Rgba::over(Rgba::rgb(4, 9, 24).with_alpha(cov(sh_d) * 0.65), col);
    col = Rgba::over(Rgba::rgb(9, 16, 36).with_alpha(cov(cur_d - 0.024)), col);
    let cur_a = cov(cur_d);
    if cur_a > 0.0 {
        let g = ((y - 0.30) / 0.48).clamp(0.0, 1.0);
        col = Rgba::over(Rgba::rgb(255, 255, 255).lerp(Rgba::rgb(186, 230, 253), g).with_alpha(cur_a), col);
    }

    col
}

/// Renders an anti-aliased RGBA buffer of size `size × size`.
pub fn render_rgba(size: u32) -> Vec<u8> {
    let samples: u32 = if size <= 32 { 3 } else { 2 };
    let inv = 1.0 / (size as f32);
    let aa = 1.05 * inv;
    let s_inv = 1.0 / (samples as f32);
    let total_inv = 1.0 / ((samples * samples) as f32);
    let mut out = Vec::with_capacity((size * size * 4) as usize);

    for py in 0..size {
        for px in 0..size {
            let (mut pr, mut pg, mut pb, mut pa) = (0.0f32, 0.0f32, 0.0f32, 0.0f32);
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

/// Crisp 32×32 RGBA notification-tray icon.
pub fn tray_icon() -> Result<Icon, tray_icon::BadIcon> {
    let size = 32u32;
    Icon::from_rgba(render_rgba(size), size, size)
}

/// Crisp 64×64 RGBA window/taskbar/dock icon.
pub fn window_icon() -> IconData {
    let size = 64u32;
    IconData {
        rgba: render_rgba(size),
        width: size,
        height: size,
    }
}
