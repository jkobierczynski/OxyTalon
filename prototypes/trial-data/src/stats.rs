//! Frame-time log for the scroll benchmark, plus process memory and CPU.

use std::io::Write;
use std::time::Instant;

pub struct FrameLog {
    name: &'static str,
    start: Instant,
    last: Option<Instant>,
    cpu_start: f64,
    /// (seconds since start, frame interval in ms, phase, all visible rows loaded)
    pub samples: Vec<(f64, f64, &'static str, bool)>,
    /// Time from the first frame with placeholder rows to the first complete one.
    fills: Vec<(&'static str, f64)>,
    gap_since: Option<Instant>,
}

impl FrameLog {
    pub fn new(name: &'static str) -> Self {
        FrameLog {
            name,
            start: Instant::now(),
            last: None,
            cpu_start: cpu_seconds(),
            samples: Vec::new(),
            fills: Vec::new(),
            gap_since: None,
        }
    }

    pub fn elapsed(&self) -> f64 {
        self.start.elapsed().as_secs_f64()
    }

    /// Record a frame; `complete` is whether every visible row had data.
    pub fn frame(&mut self, now: Instant, phase: &'static str, complete: bool) {
        if let Some(last) = self.last {
            let dt = now.duration_since(last).as_secs_f64() * 1000.0;
            self.samples.push((
                now.duration_since(self.start).as_secs_f64(),
                dt,
                phase,
                complete,
            ));
        }
        self.last = Some(now);
        match (complete, self.gap_since) {
            (false, None) => self.gap_since = Some(now),
            (true, Some(since)) => {
                self.fills
                    .push((phase, now.duration_since(since).as_secs_f64() * 1000.0));
                self.gap_since = None;
            }
            _ => {}
        }
    }

    /// Write the per-frame CSV and print a summary line per phase.
    pub fn finish(&self) -> String {
        let dir = std::env::var("TRIAL_OUT").unwrap_or_else(|_| "/tmp".into());
        let path = format!("{dir}/{}-frames.csv", self.name);
        if let Ok(mut f) = std::fs::File::create(&path) {
            let _ = writeln!(f, "t_s,frame_ms,phase,complete");
            for (t, dt, p, c) in &self.samples {
                let _ = writeln!(f, "{t:.4},{dt:.3},{p},{}", *c as u8);
            }
        }
        let wall = self.elapsed();
        let cpu = cpu_seconds() - self.cpu_start;
        let mut out = format!(
            "{}: wall {wall:.1}s cpu {cpu:.1}s ({:.0}% of one core) rss {} KiB peak {} KiB\n",
            self.name,
            100.0 * cpu / wall,
            proc_status("VmRSS"),
            proc_status("VmHWM")
        );
        let mut phases: Vec<&str> = self.samples.iter().map(|s| s.2).collect();
        phases.dedup();
        for phase in phases {
            let mut v: Vec<f64> = self
                .samples
                .iter()
                .filter(|s| s.2 == phase)
                .map(|s| s.1)
                .collect();
            v.sort_by(f64::total_cmp);
            let pct = |p: f64| v[((v.len() - 1) as f64 * p).round() as usize];
            let mean = v.iter().sum::<f64>() / v.len() as f64;
            let gaps = self.samples.iter().filter(|s| s.2 == phase && !s.3).count();
            let mut fills: Vec<f64> = self
                .fills
                .iter()
                .filter(|f| f.0 == phase)
                .map(|f| f.1)
                .collect();
            fills.sort_by(f64::total_cmp);
            let fill = match fills.len() {
                0 => String::new(),
                n => format!(
                    "  fill p50 {:.0} ms max {:.0} ms (n={n})",
                    fills[n / 2],
                    fills[n - 1]
                ),
            };
            out += &format!(
                "  {phase:<6} frames {:>5}  mean {mean:6.2} ms ({:5.1} fps)  p50 {:6.2}  p95 {:6.2}  p99 {:6.2}  max {:7.2} ms  placeholder frames {gaps}{fill}\n",
                v.len(),
                1000.0 / mean,
                pct(0.5),
                pct(0.95),
                pct(0.99),
                v[v.len() - 1]
            );
        }
        out
    }
}

/// A `/proc/self/status` field in KiB (Linux), 0 elsewhere.
pub fn proc_status(field: &str) -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with(field))
                .and_then(|l| l.split_whitespace().nth(1)?.parse().ok())
        })
        .unwrap_or(0)
}

/// User plus system CPU time of this process (Linux), 0 elsewhere.
pub fn cpu_seconds() -> f64 {
    let Ok(stat) = std::fs::read_to_string("/proc/self/stat") else {
        return 0.0;
    };
    let after = stat.rsplit(')').next().unwrap_or("");
    let f: Vec<&str> = after.split_whitespace().collect();
    let ticks: f64 = f.get(11).and_then(|v| v.parse().ok()).unwrap_or(0.0)
        + f.get(12).and_then(|v| v.parse().ok()).unwrap_or(0.0);
    ticks / 100.0
}

/// Scroll script shared by both apps: where the table's top row should be at
/// `t` seconds, or `None` when the benchmark is over.
/// 0-6 s: steady scroll at 3 000 px/s; 6-12 s: jump to a new random spot
/// every 250 ms (dragging the scrollbar, then reading); 12-14 s: idle;
/// 14-18 s: window resize (see [`bench_width`]).
pub fn bench_offset(t: f64, total_px: f32) -> Option<(f32, &'static str)> {
    if t < 6.0 {
        Some(((t * 3000.0) as f32, "steady"))
    } else if t < 12.0 {
        let n = (t * 4.0) as u64;
        let r = (n.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 11) as f64 / (1u64 << 53) as f64;
        Some(((r * total_px as f64) as f32, "jump"))
    } else if t < 14.0 {
        Some((f32::NAN, "idle"))
    } else if t < 18.0 {
        Some((f32::NAN, "resize"))
    } else {
        None
    }
}

/// Window width the app should request during the "resize" phase (14-18 s):
/// the width swings between 1000 and 1400 px once a second, like a drag.
pub fn bench_width(t: f64) -> Option<f32> {
    (14.0..18.0)
        .contains(&t)
        .then(|| (1200.0 + 200.0 * (t * std::f64::consts::TAU).cos()) as f32)
}

/// Editor stress script: 0-3 s idle with a large body loaded, then 3-8 s with
/// one keystroke per frame at character [`TYPING_AT`].
pub fn bench_typing(t: f64) -> Option<&'static str> {
    if t < 3.0 {
        Some("big-idle")
    } else if t < 8.0 {
        Some("typing")
    } else {
        None
    }
}

pub const TYPING_AT: usize = 200;
