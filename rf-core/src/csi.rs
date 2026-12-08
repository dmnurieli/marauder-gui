//! CSI_DATA parsing and the motion metric, ported from
//! `../csi-radar/host/radar.py` (`parse_csi_line`, `MotionDetector`, and the
//! synthetic `--sim` generator). Amplitudes are f32; motion math is f64.

use std::collections::VecDeque;

/// One parsed CSI frame: per-subcarrier amplitude + metadata.
#[derive(Clone, Debug)]
pub struct CsiFrame {
    pub seq: i64,
    pub mac: String,
    pub rssi: Option<i32>,
    pub channel: Option<i32>,
 /// Subcarrier amplitudes. Guard/DC bins come through as NaN.
    pub amp: Vec<f32>,
}

/// Split one CSV line, honoring the quoted trailing I/Q field (which contains
/// commas). Minimal RFC-4180-ish splitter sufficient for the firmware output.
fn csv_split(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    cur.push('"');
                    chars.next();
                } else {
                    in_quotes = false;
                }
            } else {
                cur.push(c);
            }
        } else if c == '"' {
            in_quotes = true;
        } else if c == ',' {
            out.push(cur.clone());
            cur.clear();
        } else {
            cur.push(c);
        }
    }
    out.push(cur);
    out
}

/// Parse the quoted `"[12,-3,...]"` I/Q list into raw f64 values.
fn parse_iq_list(raw: &str) -> Option<Vec<f64>> {
    let mut s = raw.trim();
    if s.starts_with('"') && s.ends_with('"') && s.len() >= 2 {
        s = &s[1..s.len() - 1];
    }
    s = s.trim();
    if s.starts_with('[') && s.ends_with(']') && s.len() >= 2 {
        s = &s[1..s.len() - 1];
    }
    if s.trim().is_empty() {
        return None;
    }
    let mut vals = Vec::new();
    for tok in s.split(',') {
        let t = tok.trim();
        if t.is_empty() {
            continue;
        }
        match t.parse::<f64>() {
            Ok(v) => vals.push(v),
            Err(_) => return None,
        }
    }
    if vals.len() < 8 {
        return None;
    }
    Some(vals)
}

/// Parse one `CSI_DATA` CSV line into a [`CsiFrame`]. Returns `None` for
/// non-CSI lines or frames with fewer than 8 finite amplitudes.
pub fn parse_csi_line(line: &str) -> Option<CsiFrame> {
    let line = line.trim();
    if line.is_empty() || !line.starts_with("CSI_DATA") {
        return None;
    }
    let row = csv_split(line);
    if row.len() < 5 {
        return None;
    }
 // Last field is the I/Q array; everything before is metadata.
    let data_raw = row.last().unwrap();
    let mut iq = parse_iq_list(data_raw)?;

 // If first_word (second-to-last field) == 1, the first pair can be junk.
    let first_word_invalid = row
.get(row.len().wrapping_sub(2))
.and_then(|s| s.trim().parse::<i64>().ok())
.map(|v| v == 1)
.unwrap_or(false);
    if first_word_invalid && iq.len() >= 4 {
        iq.drain(0..2);
    }
    if iq.len() % 2 == 1 {
        iq.pop();
    }

 // imag,real pairs -> amplitude. Non-positive -> NaN (guard/DC bins).
    let mut amp: Vec<f32> = Vec::with_capacity(iq.len() / 2);
    let mut finite = 0usize;
    let mut k = 0;
    while k + 1 < iq.len() {
        let imag = iq[k];
        let real = iq[k + 1];
        let a = imag.hypot(real);
        if a > 0.0 {
            amp.push(a as f32);
            finite += 1;
        } else {
            amp.push(f32::NAN);
        }
        k += 2;
    }
    if finite < 8 {
        return None;
    }

    let field_i32 = |idx: usize| -> Option<i32> {
        row.get(idx).and_then(|s| s.trim().parse::<i32>().ok())
    };
    let seq = field_i32(1).map(|v| v as i64).unwrap_or(0);
    let mac = row.get(2).cloned().unwrap_or_default();
    let rssi = field_i32(3);
    let channel = field_i32(16);

    Some(CsiFrame {
        seq,
        mac,
        rssi,
        channel,
        amp,
    })
}

// ---------------------------------------------------------------------------
// Motion metric
// ---------------------------------------------------------------------------

/// Empty-room baseline + short-term variance -> a smoothed 0..1 motion score.
/// Ported from `radar.py`'s `MotionDetector`.
pub struct MotionDetector {
    calib_seconds: f64,
    window: usize,
    amps: VecDeque<Vec<f64>>,
    calib_samples: Vec<Vec<f64>>,
    baseline: Option<Vec<f64>>,
    t0: Option<f64>,
    pub calibrated: bool,
    pub score: f64,
    pub intensity: f64,
    pub packets: u64,
    pub rssi: Option<i32>,
    pub mac: String,
    pub channel: Option<i32>,
    pub pps: f64,
    pkt_times: VecDeque<f64>,
    scale: f64,
}

impl Default for MotionDetector {
    fn default() -> Self {
        MotionDetector::new(8.0, 40)
    }
}

impl MotionDetector {
    pub fn new(calib_seconds: f64, window: usize) -> Self {
        MotionDetector {
            calib_seconds,
            window: window.max(1),
            amps: VecDeque::new(),
            calib_samples: Vec::new(),
            baseline: None,
            t0: None,
            calibrated: false,
            score: 0.0,
            intensity: 0.0,
            packets: 0,
            rssi: None,
            mac: String::new(),
            channel: None,
            pps: 0.0,
            pkt_times: VecDeque::with_capacity(80),
            scale: 0.02,
        }
    }

 /// Clear all state (e.g. when switching sources or toggling simulation).
    pub fn reset(&mut self) {
        *self = MotionDetector::new(self.calib_seconds, self.window);
    }

    fn normalize(amp: &[f32]) -> Vec<f64> {
 // nanmean
        let mut sum = 0.0;
        let mut n = 0usize;
        for &a in amp {
            if a.is_finite() {
                sum += a as f64;
                n += 1;
            }
        }
        let out: Vec<f64> = amp.iter().map(|&a| a as f64).collect();
        if n == 0 {
            return out.iter().map(|v| if v.is_finite() { *v } else { 0.0 }).collect();
        }
        let mu = sum / n as f64;
        if !mu.is_finite() || mu < 1e-6 {
            return out.iter().map(|v| if v.is_finite() { *v } else { 0.0 }).collect();
        }
        out.iter()
.map(|v| {
                let x = v / mu;
                if x.is_finite() {
                    x
                } else {
                    0.0
                }
            })
.collect()
    }

    fn match_len(a: &[f64], n: usize) -> Vec<f64> {
        if a.len() == n {
            return a.to_vec();
        }
        if a.len() > n {
            return a[..n].to_vec();
        }
        let mut out = vec![0.0; n];
        out[..a.len()].copy_from_slice(a);
        out
    }

 /// Feed one frame. `now` is monotonic seconds (e.g. elapsed since start).
    pub fn push(&mut self, frame: &CsiFrame, now: f64) {
        let amp = Self::normalize(&frame.amp);
        self.packets += 1;
        if frame.rssi.is_some() {
            self.rssi = frame.rssi;
        }
        if !frame.mac.is_empty() {
            self.mac = frame.mac.clone();
        }
        if frame.channel.is_some() {
            self.channel = frame.channel;
        }
        self.pkt_times.push_back(now);
        while self.pkt_times.len() > 80 {
            self.pkt_times.pop_front();
        }
        if self.pkt_times.len() >= 2 {
            let dt = self.pkt_times[self.pkt_times.len() - 1] - self.pkt_times[0];
            if dt > 0.0 {
                self.pps = (self.pkt_times.len() - 1) as f64 / dt;
            }
        }

        if !self.calibrated {
            if self.t0.is_none() {
                self.t0 = Some(now);
            }
            self.calib_samples.push(amp);
            let elapsed = now - self.t0.unwrap();
            if elapsed >= self.calib_seconds && self.calib_samples.len() >= 15 {
 // n = median of sample sizes
                let mut sizes: Vec<usize> = self.calib_samples.iter().map(|s| s.len()).collect();
                sizes.sort_unstable();
                let n = sizes[sizes.len() / 2].max(1);
                let stacked: Vec<Vec<f64>> = self
.calib_samples
.iter()
.map(|s| Self::match_len(s, n))
.collect();
                let rows = stacked.len();
                let mut baseline = vec![0.0; n];
                for s in &stacked {
                    for j in 0..n {
                        baseline[j] += s[j];
                    }
                }
                for b in baseline.iter_mut() {
                    *b /= rows as f64;
                }
 // residual rms
                let mut sq = 0.0;
                for s in &stacked {
                    for j in 0..n {
                        let r = s[j] - baseline[j];
                        sq += r * r;
                    }
                }
                let rms = (sq / (rows * n) as f64).sqrt();
                self.scale = (rms * 6.0).max(0.01);
                self.baseline = Some(baseline);
                self.calibrated = true;
                self.amps.clear();
            }
            return;
        }

        let baseline = self.baseline.as_ref().unwrap();
        let bn = baseline.len();
        let amp = Self::match_len(&amp, bn);
        self.amps.push_back(amp.clone());
        while self.amps.len() > self.window {
            self.amps.pop_front();
        }

 // dev = mean over subcarriers of (amp - baseline)^2
        let mut dev = 0.0;
        for j in 0..bn {
            let d = amp[j] - baseline[j];
            dev += d * d;
        }
        dev /= bn as f64;

 // var = mean over subcarriers of per-subcarrier variance across window
        let var = if self.amps.len() >= 5 {
            let m = self.amps.len() as f64;
            let mut total = 0.0;
            for j in 0..bn {
                let mut mean = 0.0;
                for s in &self.amps {
                    mean += s[j];
                }
                mean /= m;
                let mut v = 0.0;
                for s in &self.amps {
                    let d = s[j] - mean;
                    v += d * d;
                }
                total += v / m;
            }
            total / bn as f64
        } else {
            0.0
        };

        let raw = 0.35 * dev + 0.65 * var;
        self.score = 0.72 * self.score + 0.28 * raw;
        self.intensity = 1.0 - (-self.score / self.scale).exp();
        if !self.intensity.is_finite() {
            self.intensity = 0.0;
        }
        self.intensity = self.intensity.clamp(0.0, 1.0);
    }

 /// Calibration progress in 0..1 (uses `now` as monotonic seconds).
    pub fn calib_progress(&self, now: f64) -> f64 {
        if self.calibrated {
            return 1.0;
        }
        match self.t0 {
            None => 0.0,
            Some(t0) => ((now - t0) / self.calib_seconds.max(0.1)).clamp(0.0, 1.0),
        }
    }
}

// ---------------------------------------------------------------------------
// Synthetic CSI generator (the `--sim` source), ported from radar.py
// ---------------------------------------------------------------------------

/// Cheap deterministic pseudo-noise in roughly [-1, 1] from a seed.
fn pseudo_noise(seed: f64) -> f64 {
    let s = (seed * 12.9898).sin() * 43758.5453;
    let frac = s - s.floor();
    frac * 2.0 - 1.0
}

/// 0 during calibration, then quiet / walk cycles. Mirrors `motion_profile`.
pub fn motion_profile(t: f64, calib: f64) -> f64 {
    if t < calib {
        return 0.0;
    }
    let u = t - calib;
    let cycle = 12.0;
    let phase = u % cycle;
    if (3.0..6.5).contains(&phase) {
        return 0.55 + 0.45 * (std::f64::consts::PI * (phase - 3.0) / 3.5).sin();
    }
    if (8.0..11.0).contains(&phase) {
        return 0.35 + 0.4 * (std::f64::consts::PI * (phase - 8.0) / 3.0).sin();
    }
    0.0
}

/// Stable multipath shape + a motion-dependent perturbation (`_synthetic_amp`).
fn synthetic_amp(n_sc: usize, t: f64, motion: f64, seq: i64) -> Vec<f32> {
    use std::f64::consts::PI;
    let mut out = Vec::with_capacity(n_sc);
    for i in 0..n_sc {
        let k = i as f64;
        let mut base = 18.0 + 6.0 * (k / 5.5).sin() + 2.0 * (k / 2.3).cos();
        base += 0.15 * (2.0 * PI * 0.07 * t + k / 8.0).sin();
        if motion > 0.0 {
            let sway = motion * 5.0 * (2.0 * PI * 1.7 * t + k / 4.0).sin()
                + motion * 3.0 * (2.0 * PI * 3.1 * t + k / 2.2).sin()
                + motion * 2.0 * (2.0 * PI * 0.9 * t + k / 7.0).cos();
            base += sway;
        }
        base += 0.12 * pseudo_noise(seq as f64 * 0.731 + k * 1.137);
        out.push(base.max(0.5) as f32);
    }
    out
}

/// Produce one synthetic [`CsiFrame`] at sim-time `t` (seconds). `calib_seconds`
/// controls when the walker appears. Quiet baseline, then walking bursts.
pub fn synthetic_csi_frame(seq: i64, t: f64, calib_seconds: f64) -> CsiFrame {
    let n_sc = 52;
    let motion = motion_profile(t, calib_seconds);
    let amp = synthetic_amp(n_sc, t, motion, seq);
    let rssi = -42 - (2.0 * motion) as i32 + (pseudo_noise(seq as f64 * 3.3).round() as i32);
    CsiFrame {
        seq,
        mac: "aa:bb:cc:dd:ee:ff".to_string(),
        rssi: Some(rssi),
        channel: Some(6),
        amp,
    }
}
