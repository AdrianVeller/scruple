use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux as platform;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
use macos as platform;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as platform;

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod unsupported;
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
use unsupported as platform;

pub const DEFAULT_IDLE_MAX_LOAD_PERCENT: u8 = 100;
pub const DEFAULT_IDLE_MAX_PSI_PERCENT: u8 = 50;
pub const DEFAULT_TJMAX_C: u8 = 100;
const SAMPLE_INTERVAL: Duration = Duration::from_secs(1);
pub(crate) const PARKED_POLL: Duration = Duration::from_millis(200);
const FULL_SPEED: u32 = 1000;
const LOAD_TAU_SECS: f64 = 2.0;
const THROTTLE_TAU_SECS: f64 = 4.0;
const THROTTLE_ZERO_AT_TIME_FRACTION: f64 = 0.5;
const TEMP_FLOOR_C: f64 = 30.0;
const TEMP_TAU_SECS: f64 = 4.0;
const SPEED_TAU_SECS: f64 = 3.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdleConfig {
    pub max_load_percent: u8,
    pub max_psi_percent: u8,
    pub max_temp_c: Option<u8>,
    pub use_load: bool,
    pub use_psi: bool,
    pub use_thermal: bool,
}

impl Default for IdleConfig {
    fn default() -> Self {
        Self {
            max_load_percent: DEFAULT_IDLE_MAX_LOAD_PERCENT,
            max_psi_percent: DEFAULT_IDLE_MAX_PSI_PERCENT,
            max_temp_c: None,
            use_load: true,
            use_psi: true,
            use_thermal: true,
        }
    }
}

impl IdleConfig {
    pub fn with_signals(mut self, load: bool, psi: bool, thermal: bool) -> Self {
        self.use_load = load;
        self.use_psi = psi;
        self.use_thermal = thermal;
        self
    }

    pub fn with_max_load(mut self, percent: Option<u8>) -> Self {
        if let Some(p) = percent {
            self.max_load_percent = p.clamp(1, 100);
        }
        self
    }

    pub fn with_max_psi(mut self, percent: Option<u8>) -> Self {
        if let Some(p) = percent {
            self.max_psi_percent = p.clamp(1, 100);
        }
        self
    }

    pub fn with_max_temp(mut self, celsius: Option<u8>) -> Self {
        self.max_temp_c = celsius;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuTimes {
    pub busy: u64,
    pub total: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Thermal {
    pub temp_c: Option<f64>,
    pub tjmax_c: Option<f64>,
    pub throttle: Option<f64>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct ThrottleSample {
    pub package_ms: u64,
    pub packages: u64,
    pub core_ms: u64,
    pub cpus: u64,
}

pub fn foreign_load(prev: CpuTimes, cur: CpuTimes) -> Option<f64> {
    let total = cur.total.checked_sub(prev.total)?;
    if total == 0 {
        return None;
    }
    let busy = cur.busy.saturating_sub(prev.busy);
    Some((busy as f64 / total as f64).min(1.0))
}

pub fn exclude_own_busy(system_busy: u64, own: u64) -> u64 {
    system_busy.saturating_sub(own)
}

pub fn pressure_fraction(value: f64, zero_at: f64) -> f64 {
    if zero_at <= 0.0 {
        return 1.0;
    }
    (value / zero_at).clamp(0.0, 1.0)
}

pub fn temp_fraction(temp_c: f64, tjmax_c: f64) -> f64 {
    if !temp_c.is_finite() || !tjmax_c.is_finite() {
        return 0.0;
    }
    let span = tjmax_c - TEMP_FLOOR_C;
    if span <= 0.0 {
        return 1.0;
    }
    let headroom = (tjmax_c - temp_c).clamp(0.0, span);
    1.0 - (1.0 + headroom).ln() / (1.0 + span).ln()
}

pub fn speed_from_fractions(fractions: &[f64]) -> u32 {
    let worst = fractions.iter().copied().fold(0.0_f64, f64::max);
    ((1.0 - worst.clamp(0.0, 1.0)) * f64::from(FULL_SPEED)).round() as u32
}

pub fn target_speed(cfg: &IdleConfig, load: f64, psi: f64, thermal: f64) -> u32 {
    let mut fractions = Vec::with_capacity(3);
    if cfg.use_load {
        fractions.push(load);
    }
    if cfg.use_psi {
        fractions.push(psi);
    }
    if cfg.use_thermal {
        fractions.push(thermal);
    }
    speed_from_fractions(&fractions)
}

pub fn workers_allowed(total: usize, permille: u32) -> usize {
    let n = (total as u64 * u64::from(permille.min(FULL_SPEED)) + 500) / u64::from(FULL_SPEED);
    n as usize
}

pub fn throttled_time_fraction(prev: ThrottleSample, cur: ThrottleSample, elapsed_ms: f64) -> f64 {
    if elapsed_ms <= 0.0 {
        return 0.0;
    }
    let package = cur.package_ms.saturating_sub(prev.package_ms) as f64
        / (elapsed_ms * cur.packages.max(1) as f64);
    let cpus = cur.cpus.max(1) as f64;
    let core = cur.core_ms.saturating_sub(prev.core_ms) as f64 / (elapsed_ms * cpus);
    package.max(core).clamp(0.0, 1.0)
}

pub fn throttle_fraction(smoothed_time_fraction: f64) -> f64 {
    (smoothed_time_fraction / THROTTLE_ZERO_AT_TIME_FRACTION).clamp(0.0, 1.0)
}

pub fn severity_to_throttle_time(severity: f64) -> f64 {
    severity.clamp(0.0, 1.0) * THROTTLE_ZERO_AT_TIME_FRACTION
}

#[cfg(test)]
pub(crate) const SEVERITY_SPEED_TABLE: [(f64, u32); 5] =
    [(0.0, 1000), (0.25, 750), (0.5, 500), (0.75, 250), (1.0, 0)];

#[cfg(test)]
pub(crate) fn speed_for_throttle_time(throttle_time: f64) -> u32 {
    speed_from_fractions(&[throttle_fraction(throttle_time)])
}

pub fn idle_detection_supported() -> bool {
    static SUPPORTED: OnceLock<bool> = OnceLock::new();
    *SUPPORTED.get_or_init(probe_idle_detection)
}

fn probe_idle_detection() -> bool {
    #[cfg(test)]
    DETECTION_PROBES.fetch_add(1, Ordering::SeqCst);
    platform::Platform::new().cpu_times().is_some()
}

#[cfg(test)]
static DETECTION_PROBES: AtomicUsize = AtomicUsize::new(0);

#[cfg(test)]
pub(crate) static PLATFORM_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub struct IdleGate {
    speed_permille: AtomicU32,
    parked: AtomicUsize,
    config: IdleConfig,
    #[cfg(test)]
    lowered_threads: std::sync::Mutex<Vec<thread::ThreadId>>,
}

impl IdleGate {
    pub fn start(config: IdleConfig) -> Arc<Self> {
        let gate = Arc::new(Self {
            speed_permille: AtomicU32::new(FULL_SPEED),
            parked: AtomicUsize::new(0),
            config,
            #[cfg(test)]
            lowered_threads: Default::default(),
        });
        let weak = Arc::downgrade(&gate);
        thread::spawn(move || sample_loop(weak));
        gate
    }

    pub fn config(&self) -> IdleConfig {
        self.config
    }

    pub fn speed_permille(&self) -> u32 {
        self.speed_permille.load(Ordering::Relaxed)
    }

    pub fn worker_allowed(&self, idx: usize, total: usize) -> bool {
        idx < workers_allowed(total, self.speed_permille())
    }

    pub fn wait_until_allowed(&self, idx: usize, total: usize, stop: &[&AtomicBool]) -> bool {
        let stopped = || stop.iter().any(|s| s.load(Ordering::Acquire));
        if self.worker_allowed(idx, total) {
            return !stopped();
        }
        self.parked.fetch_add(1, Ordering::AcqRel);
        while !self.worker_allowed(idx, total) && !stopped() {
            thread::sleep(PARKED_POLL);
        }
        self.parked.fetch_sub(1, Ordering::AcqRel);
        !stopped()
    }

    pub fn parked_workers(&self) -> usize {
        self.parked.load(Ordering::Acquire)
    }

    pub fn lower_current_thread_priority(&self) {
        #[cfg(test)]
        self.lowered_threads
            .lock()
            .unwrap()
            .push(thread::current().id());
        platform::lower_thread_priority();
    }

    #[cfg(test)]
    pub(crate) fn lowered_threads(&self) -> Vec<thread::ThreadId> {
        self.lowered_threads.lock().unwrap().clone()
    }

    #[cfg(test)]
    pub(crate) fn manual(speed_permille: u32) -> Arc<Self> {
        Arc::new(Self {
            speed_permille: AtomicU32::new(speed_permille),
            parked: AtomicUsize::new(0),
            config: IdleConfig::default(),
            lowered_threads: Default::default(),
        })
    }

    #[cfg(test)]
    pub(crate) fn set_speed_permille(&self, speed_permille: u32) {
        self.speed_permille.store(speed_permille, Ordering::Relaxed);
    }
}

pub(crate) struct Ema {
    value: Option<f64>,
    tau_secs: f64,
}

impl Ema {
    pub(crate) fn new(tau_secs: f64) -> Self {
        Self {
            value: None,
            tau_secs,
        }
    }

    pub(crate) fn push(&mut self, raw: f64, dt_secs: f64) -> f64 {
        let v = match self.value {
            Some(prev) => prev + (raw - prev) * ema_alpha(dt_secs, self.tau_secs),
            None => raw,
        };
        self.value = Some(v);
        v
    }
}

pub fn ema_alpha(dt_secs: f64, tau_secs: f64) -> f64 {
    if tau_secs <= 0.0 {
        return 1.0;
    }
    1.0 - (-dt_secs.max(0.0) / tau_secs).exp()
}

fn sample_loop(gate: Weak<IdleGate>) {
    let mut os = platform::Platform::new();
    let mut prev_cpu = os.cpu_times();
    let mut load = Ema::new(LOAD_TAU_SECS);
    let mut psi = Ema::new(LOAD_TAU_SECS);
    let mut temp_avg = Ema::new(TEMP_TAU_SECS);
    let mut throttle_avg = Ema::new(THROTTLE_TAU_SECS);
    let mut speed_avg = Ema::new(SPEED_TAU_SECS);
    let mut tjmax_cache: Option<f64> = None;
    let mut last_tick = Instant::now();
    let mut last_logged = u32::MAX;
    loop {
        thread::sleep(SAMPLE_INTERVAL);
        let Some(gate) = gate.upgrade() else { return };
        let cfg = gate.config;
        let elapsed = last_tick.elapsed();
        last_tick = Instant::now();
        let dt = elapsed.as_secs_f64();

        let cur_cpu = os.cpu_times();
        let load_pct = if cfg.use_load {
            match (prev_cpu, cur_cpu) {
                (Some(p), Some(c)) => foreign_load(p, c).map(|l| load.push(l, dt) * 100.0),
                _ => None,
            }
        } else {
            None
        };
        prev_cpu = cur_cpu;
        let load_frac = load_pct
            .map(|v| pressure_fraction(v, f64::from(cfg.max_load_percent)))
            .unwrap_or(0.0);

        let psi_pct = if cfg.use_psi {
            os.pressure_percent(elapsed).map(|v| psi.push(v, dt))
        } else {
            None
        };
        let psi_frac = psi_pct
            .map(|v| pressure_fraction(v, f64::from(cfg.max_psi_percent)))
            .unwrap_or(0.0);

        let mut temp = None;
        let mut thermal = None;
        let mut tjmax = cfg
            .max_temp_c
            .map(f64::from)
            .unwrap_or(f64::from(DEFAULT_TJMAX_C));
        if cfg.use_thermal {
            let reading = os.thermal(elapsed);
            let throttle_frac = reading
                .throttle
                .map(|t| throttle_fraction(throttle_avg.push(t, dt)));
            if tjmax_cache.is_none() {
                tjmax_cache = reading.tjmax_c;
            }
            tjmax = cfg
                .max_temp_c
                .map(f64::from)
                .or(tjmax_cache)
                .unwrap_or(f64::from(DEFAULT_TJMAX_C));
            temp = reading
                .temp_c
                .filter(|t| t.is_finite())
                .map(|t| temp_avg.push(t, dt));
            thermal = thermal_signal(throttle_frac, temp.map(|t| temp_fraction(t, tjmax)));
        }
        let thermal_frac = thermal.unwrap_or(0.0);

        let target = target_speed(&cfg, load_frac, psi_frac, thermal_frac);
        let speed = speed_avg.push(f64::from(target), dt).round() as u32;
        gate.speed_permille.store(speed, Ordering::Relaxed);

        let bucket = speed / 100;
        if bucket != last_logged {
            last_logged = bucket;
            eprintln!(
                "[idle] load {} psi {} thermal {}{} -> mining at {}% of threads",
                signal_label(
                    cfg.use_load,
                    load_pct.map(|v| format!("{v:.0}%/{}%", cfg.max_load_percent))
                ),
                signal_label(
                    cfg.use_psi,
                    psi_pct.map(|v| format!("{v:.0}/{}%", cfg.max_psi_percent))
                ),
                signal_label(cfg.use_thermal, thermal.map(percent)),
                temp.map_or(String::new(), |t| format!(" ({t:.0}C of {tjmax:.0}C)")),
                speed / 10
            );
        }
    }
}

pub fn thermal_signal(throttle: Option<f64>, temp: Option<f64>) -> Option<f64> {
    match (throttle, temp) {
        (None, None) => None,
        (a, b) => Some(a.unwrap_or(0.0).max(b.unwrap_or(0.0))),
    }
}

fn percent(fraction: f64) -> String {
    format!("{:.0}%", fraction * 100.0)
}

fn signal_label(enabled: bool, value: Option<String>) -> String {
    if !enabled {
        return "off".to_string();
    }
    value.unwrap_or_else(|| "n/a".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platform_throttle_severity_maps_linearly_to_speed() {
        for (severity, speed) in SEVERITY_SPEED_TABLE {
            assert_eq!(
                speed_for_throttle_time(severity_to_throttle_time(severity)),
                speed,
                "{severity}"
            );
        }
        assert_eq!(speed_for_throttle_time(severity_to_throttle_time(2.0)), 0);
        assert_eq!(
            speed_for_throttle_time(severity_to_throttle_time(-1.0)),
            1000
        );
    }

    #[test]
    fn idle_detection_probe_runs_once_however_often_it_is_asked() {
        let _platform = PLATFORM_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let first = idle_detection_supported();
        for _ in 0..100 {
            assert_eq!(idle_detection_supported(), first);
        }
        assert_eq!(DETECTION_PROBES.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn niced_work_is_not_foreign_load() {
        let a = CpuTimes {
            busy: 100,
            total: 1000,
        };
        let b = CpuTimes {
            busy: 100,
            total: 1400,
        };
        assert_eq!(foreign_load(a, b), Some(0.0));
    }

    #[test]
    fn foreign_load_fraction() {
        let a = CpuTimes { busy: 0, total: 0 };
        let b = CpuTimes {
            busy: 300,
            total: 1000,
        };
        assert_eq!(foreign_load(a, b), Some(0.3));
        assert_eq!(foreign_load(b, b), None);
    }

    #[test]
    fn own_time_is_subtracted_and_never_underflows() {
        assert_eq!(exclude_own_busy(1000, 400), 600);
        assert_eq!(exclude_own_busy(100, 400), 0);
    }

    #[test]
    fn speed_is_one_minus_worst_signal() {
        assert_eq!(speed_from_fractions(&[0.0, 0.0, 0.0]), 1000);
        assert_eq!(speed_from_fractions(&[0.5, 0.0, 0.0]), 500);
        assert_eq!(speed_from_fractions(&[0.1, 0.8, 0.3]), 200);
        assert_eq!(speed_from_fractions(&[0.0, 0.0, 1.0]), 0);
        assert_eq!(speed_from_fractions(&[2.0]), 0);
        assert_eq!(speed_from_fractions(&[]), 1000);
    }

    #[test]
    fn disabled_signals_are_ignored_in_the_worst_of() {
        let all = IdleConfig::default();
        assert_eq!(target_speed(&all, 0.1, 0.2, 1.0), 0);
        let no_thermal = all.with_signals(true, true, false);
        assert_eq!(target_speed(&no_thermal, 0.1, 0.2, 1.0), 800);
        let no_load = all.with_signals(false, true, true);
        assert_eq!(target_speed(&no_load, 1.0, 0.2, 0.3), 700);
        let no_psi = all.with_signals(true, false, true);
        assert_eq!(target_speed(&no_psi, 0.1, 1.0, 0.3), 700);
        let none = all.with_signals(false, false, false);
        assert_eq!(target_speed(&none, 1.0, 1.0, 1.0), 1000);
    }

    #[test]
    fn thermal_signal_is_absent_without_any_reading() {
        assert_eq!(thermal_signal(None, None), None);
        assert_eq!(
            signal_label(true, thermal_signal(None, None).map(percent)),
            "n/a"
        );
        assert_eq!(thermal_signal(Some(0.2), None), Some(0.2));
        assert_eq!(thermal_signal(None, Some(0.3)), Some(0.3));
        assert_eq!(thermal_signal(Some(0.2), Some(0.3)), Some(0.3));
        assert_eq!(signal_label(true, Some(percent(0.25))), "25%");
    }

    #[test]
    fn non_finite_temperatures_do_not_park_workers() {
        assert_eq!(temp_fraction(f64::NAN, 100.0), 0.0);
        assert_eq!(temp_fraction(f64::INFINITY, 100.0), 0.0);
        assert_eq!(temp_fraction(60.0, f64::NAN), 0.0);
    }

    #[test]
    fn signal_labels_show_off_and_na() {
        assert_eq!(signal_label(false, Some("5%".into())), "off");
        assert_eq!(signal_label(true, None), "n/a");
        assert_eq!(signal_label(true, Some("5%".into())), "5%");
    }

    #[test]
    fn default_load_limit_is_100_percent_so_only_full_load_parks_everything() {
        let cfg = IdleConfig::default();
        assert_eq!(cfg.max_load_percent, 100);
        assert_eq!(
            pressure_fraction(80.0, f64::from(cfg.max_load_percent)),
            0.8
        );
        assert_eq!(
            pressure_fraction(100.0, f64::from(cfg.max_load_percent)),
            1.0
        );
    }

    #[test]
    fn load_fraction_reaches_one_at_limit() {
        assert_eq!(pressure_fraction(0.0, 80.0), 0.0);
        assert_eq!(pressure_fraction(40.0, 80.0), 0.5);
        assert_eq!(pressure_fraction(80.0, 80.0), 1.0);
        assert_eq!(pressure_fraction(95.0, 80.0), 1.0);
    }

    #[test]
    fn worker_count_scales_with_speed() {
        assert_eq!(workers_allowed(48, 1000), 48);
        assert_eq!(workers_allowed(48, 500), 24);
        assert_eq!(workers_allowed(48, 0), 0);
        assert_eq!(workers_allowed(1, 400), 0);
        assert_eq!(workers_allowed(1, 600), 1);
    }

    #[test]
    fn highest_indices_park_first() {
        let gate = IdleGate::manual(500);
        let running: Vec<bool> = (0..4).map(|i| gate.worker_allowed(i, 4)).collect();
        assert_eq!(running, vec![true, true, false, false]);
    }

    #[test]
    fn brief_throttle_blips_barely_move_the_throttle_signal() {
        let prev = ThrottleSample {
            package_ms: 1000,
            packages: 1,
            core_ms: 5000,
            cpus: 32,
        };
        let blip = ThrottleSample {
            package_ms: 1000 + 227,
            packages: 1,
            core_ms: 5000 + 14,
            cpus: 32,
        };
        let f = throttled_time_fraction(prev, blip, 1000.0);
        assert!((f - 0.227).abs() < 1e-9);
        let mut avg = Ema::new(THROTTLE_TAU_SECS);
        avg.push(0.0, 1.0);
        let smoothed = avg.push(f, 1.0);
        assert!(throttle_fraction(smoothed) < 0.25);
    }

    #[test]
    fn sustained_throttling_drives_the_throttle_signal_to_one() {
        let prev = ThrottleSample {
            package_ms: 0,
            packages: 1,
            core_ms: 0,
            cpus: 8,
        };
        let cur = ThrottleSample {
            package_ms: 600,
            packages: 1,
            core_ms: 0,
            cpus: 8,
        };
        let f = throttled_time_fraction(prev, cur, 1000.0);
        assert_eq!(throttle_fraction(f), 1.0);
        assert_eq!(throttle_fraction(0.0), 0.0);
        let none = throttled_time_fraction(cur, cur, 1000.0);
        assert_eq!(none, 0.0);
        assert_eq!(throttled_time_fraction(prev, cur, 0.0), 0.0);
    }

    #[test]
    fn ema_alpha_depends_on_elapsed_time_and_tau() {
        assert_eq!(ema_alpha(1.0, 0.0), 1.0);
        assert_eq!(ema_alpha(0.0, 2.0), 0.0);
        let a1 = ema_alpha(1.0, 2.0);
        assert!((a1 - (1.0 - (-0.5f64).exp())).abs() < 1e-12);
        let two_half = 1.0 - (1.0 - ema_alpha(0.5, 2.0)).powi(2);
        assert!((two_half - a1).abs() < 1e-12);
    }

    #[test]
    fn ema_converges_smoothly_without_overshoot() {
        let mut e = Ema::new(3.0);
        assert_eq!(e.push(1000.0, 1.0), 1000.0);
        let mut prev = 1000.0;
        for _ in 0..30 {
            let v = e.push(0.0, 1.0);
            assert!(v < prev && v >= 0.0);
            prev = v;
        }
        assert!(prev < 1.0);
    }

    #[test]
    fn ema_step_response_hits_63_percent_after_one_tau() {
        let mut e = Ema::new(4.0);
        e.push(0.0, 1.0);
        let mut v = 0.0;
        for _ in 0..4 {
            v = e.push(1.0, 1.0);
        }
        assert!((v - (1.0 - (-1.0f64).exp())).abs() < 1e-9);
    }

    #[test]
    fn temp_fraction_is_log_scaled_to_tjmax() {
        assert!((temp_fraction(100.0, 100.0) - 1.0).abs() < 1e-9);
        assert!(temp_fraction(30.0, 100.0).abs() < 1e-9);
        assert!(temp_fraction(20.0, 100.0).abs() < 1e-9);
        assert!(temp_fraction(120.0, 100.0) >= 1.0 - 1e-9);
        let t60 = temp_fraction(60.0, 100.0);
        let t80 = temp_fraction(80.0, 100.0);
        let t95 = temp_fraction(95.0, 100.0);
        assert!(t60 < 0.2, "{t60}");
        assert!(t80 > 0.25 && t80 < 0.35, "{t80}");
        assert!(t95 > 0.55, "{t95}");
        assert!(t60 < t80 && t80 < t95);
        assert!(t95 - t80 > t80 - t60 - 0.05);
    }
}
