use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::{CpuTimes, Thermal, ThrottleSample};

const WORKER_NICE: i32 = 19;
const CGROUP_REFRESH_SAMPLES: u32 = 30;
const TJMAX_MIN_C: f64 = 52.0;
const TJMAX_MAX_C: f64 = 125.0;

pub fn parse_proc_stat(text: &str) -> Option<CpuTimes> {
    let line = text.lines().next()?;
    let mut fields = line.split_whitespace();
    if fields.next()? != "cpu" {
        return None;
    }
    let v: Vec<u64> = fields.map(|f| f.parse().unwrap_or(0)).collect();
    if v.len() < 4 {
        return None;
    }
    let get = |i: usize| v.get(i).copied().unwrap_or(0);
    let (user, nice, system, idle, iowait, irq, softirq, steal) = (
        get(0),
        get(1),
        get(2),
        get(3),
        get(4),
        get(5),
        get(6),
        get(7),
    );
    Some(CpuTimes {
        busy: user + system + irq + softirq,
        total: user + nice + system + idle + iowait + irq + softirq + steal,
    })
}

pub fn parse_pressure_some_total(text: &str) -> Option<u64> {
    let line = text.lines().find(|l| l.starts_with("some "))?;
    line.split_whitespace()
        .find_map(|f| f.strip_prefix("total="))?
        .parse()
        .ok()
}

pub fn own_cgroup_path(proc_self_cgroup: &str) -> Option<String> {
    proc_self_cgroup
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .map(|p| p.trim().to_string())
}

pub fn sibling_pressure_files(root: &Path, own: &str) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut cur = root.to_path_buf();
    for comp in own.split('/').filter(|c| !c.is_empty()) {
        if let Ok(entries) = std::fs::read_dir(&cur) {
            for entry in entries.flatten() {
                if entry.file_name().to_string_lossy() == comp {
                    continue;
                }
                let file = entry.path().join("cpu.pressure");
                if file.is_file() {
                    files.push(file);
                }
            }
        }
        cur = cur.join(comp);
    }
    files.sort();
    files
}

fn package_sensor_prefix(label: &str) -> bool {
    let l = label.trim();
    l.starts_with("Package id") || l == "Tctl" || l == "Tdie"
}

fn read_millidegrees(path: PathBuf) -> Option<f64> {
    let milli: i64 = std::fs::read_to_string(path).ok()?.trim().parse().ok()?;
    Some(milli as f64 / 1000.0)
}

fn plausible_tjmax(celsius: f64) -> Option<f64> {
    (TJMAX_MIN_C..=TJMAX_MAX_C)
        .contains(&celsius)
        .then_some(celsius)
}

pub fn read_cpu_temp_in(hwmon_root: &Path) -> Option<(f64, Option<f64>)> {
    let read_c = read_millidegrees;
    let mut hottest: Option<(f64, Option<f64>)> = None;
    for entry in std::fs::read_dir(hwmon_root).ok()?.flatten() {
        let dir = entry.path();
        let name = std::fs::read_to_string(dir.join("name")).unwrap_or_default();
        if !matches!(name.trim(), "coretemp" | "k10temp" | "zenpower") {
            continue;
        }
        let mut chosen: Option<String> = None;
        for n in 1..=64 {
            let label =
                std::fs::read_to_string(dir.join(format!("temp{n}_label"))).unwrap_or_default();
            if package_sensor_prefix(&label) && dir.join(format!("temp{n}_input")).is_file() {
                chosen = Some(format!("temp{n}"));
                break;
            }
        }
        let base = chosen.unwrap_or_else(|| "temp1".to_string());
        let Some(t) = read_c(dir.join(format!("{base}_input"))) else {
            continue;
        };
        let crit = read_c(dir.join(format!("{base}_crit"))).and_then(plausible_tjmax);
        if hottest.is_none_or(|(h, _)| t > h) {
            hottest = Some((t, crit));
        }
    }
    hottest
}

fn read_throttle_sample() -> Option<ThrottleSample> {
    read_throttle_sample_in(Path::new("/sys/devices/system/cpu"))
}

fn read_throttle_sample_in(cpu_root: &Path) -> Option<ThrottleSample> {
    let mut s = ThrottleSample::default();
    let mut seen = false;
    let mut packages: HashMap<i64, u64> = HashMap::new();
    for entry in std::fs::read_dir(cpu_root).ok()?.flatten() {
        let dir = entry.path().join("thermal_throttle");
        let read = |name: &str| -> Option<u64> {
            std::fs::read_to_string(dir.join(name))
                .ok()?
                .trim()
                .parse()
                .ok()
        };
        if let Some(v) = read("package_throttle_total_time_ms") {
            let package =
                std::fs::read_to_string(entry.path().join("topology/physical_package_id"))
                    .ok()
                    .and_then(|t| t.trim().parse().ok())
                    .unwrap_or(0);
            let slot = packages.entry(package).or_default();
            *slot = (*slot).max(v);
            seen = true;
        }
        if let Some(v) = read("core_throttle_total_time_ms") {
            s.core_ms += v;
            s.cpus += 1;
            seen = true;
        }
    }
    s.package_ms = packages.values().sum();
    s.packages = packages.len() as u64;
    seen.then_some(s)
}

struct PsiSampler {
    cgroup_root: PathBuf,
    proc_self_cgroup: PathBuf,
    paths: Vec<PathBuf>,
    prev: HashMap<PathBuf, u64>,
    samples_since_refresh: u32,
}

impl PsiSampler {
    fn new(cgroup_root: &Path, proc_self_cgroup: &Path) -> Self {
        Self {
            cgroup_root: cgroup_root.to_path_buf(),
            proc_self_cgroup: proc_self_cgroup.to_path_buf(),
            paths: Vec::new(),
            prev: HashMap::new(),
            samples_since_refresh: CGROUP_REFRESH_SAMPLES,
        }
    }

    fn refresh_paths(&mut self) {
        let root = self.cgroup_root.as_path();
        let own = std::fs::read_to_string(&self.proc_self_cgroup)
            .ok()
            .and_then(|t| own_cgroup_path(&t))
            .unwrap_or_default();
        self.paths = sibling_pressure_files(root, &own);
        self.samples_since_refresh = 0;
    }

    fn sample(&mut self, elapsed: Duration) -> Option<f64> {
        if self.samples_since_refresh >= CGROUP_REFRESH_SAMPLES {
            self.refresh_paths();
        }
        self.samples_since_refresh += 1;
        let elapsed_us = elapsed.as_micros() as f64;
        if elapsed_us <= 0.0 {
            return None;
        }
        let mut worst: Option<f64> = None;
        let mut next = HashMap::new();
        for path in &self.paths {
            let Some(total) = std::fs::read_to_string(path)
                .ok()
                .and_then(|t| parse_pressure_some_total(&t))
            else {
                continue;
            };
            if let Some(prev) = self.prev.get(path) {
                let pct = total.saturating_sub(*prev) as f64 / elapsed_us * 100.0;
                worst = Some(worst.map_or(pct, |w: f64| w.max(pct)));
            }
            next.insert(path.clone(), total);
        }
        self.prev = next;
        worst
    }
}

pub struct Platform {
    psi: PsiSampler,
    prev_throttle: Option<ThrottleSample>,
}

impl Platform {
    pub fn new() -> Self {
        Self {
            psi: PsiSampler::new(Path::new("/sys/fs/cgroup"), Path::new("/proc/self/cgroup")),
            prev_throttle: read_throttle_sample(),
        }
    }

    pub fn cpu_times(&mut self) -> Option<CpuTimes> {
        parse_proc_stat(&std::fs::read_to_string("/proc/stat").ok()?)
    }

    pub fn pressure_percent(&mut self, elapsed: Duration) -> Option<f64> {
        self.psi.sample(elapsed)
    }

    pub fn thermal(&mut self, elapsed: Duration) -> Thermal {
        let cur = read_throttle_sample();
        let throttle = match (self.prev_throttle, cur) {
            (Some(p), Some(c)) => Some(super::throttled_time_fraction(
                p,
                c,
                elapsed.as_secs_f64() * 1000.0,
            )),
            _ => None,
        };
        self.prev_throttle = cur;
        let temp = read_cpu_temp_in(Path::new("/sys/class/hwmon"));
        Thermal {
            temp_c: temp.map(|t| t.0),
            tjmax_c: temp.and_then(|t| t.1),
            throttle,
        }
    }
}

pub fn lower_thread_priority() {
    unsafe {
        let tid = libc::syscall(libc::SYS_gettid) as libc::id_t;
        libc::setpriority(libc::PRIO_PROCESS, tid, WORKER_NICE);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "cpu  100 50 100 700 40 5 5 0 0 0\ncpu0 1 1 1 1 1 1 1 0 0 0\n";

    #[test]
    fn parses_proc_stat_and_excludes_nice_from_busy() {
        let t = parse_proc_stat(SAMPLE).unwrap();
        assert_eq!(t.busy, 100 + 100 + 5 + 5);
        assert_eq!(t.total, 100 + 50 + 100 + 700 + 40 + 5 + 5);
    }

    #[test]
    fn rejects_non_cpu_line() {
        assert!(parse_proc_stat("intr 1 2 3").is_none());
        assert!(parse_proc_stat("").is_none());
    }

    #[test]
    fn parses_pressure_some_total_not_full() {
        let text = "some avg10=16.25 avg60=13.89 avg300=12.38 total=7040946433\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=5\n";
        assert_eq!(parse_pressure_some_total(text), Some(7040946433));
        assert_eq!(parse_pressure_some_total("full total=5"), None);
        assert_eq!(parse_pressure_some_total(""), None);
    }

    #[test]
    fn parses_cgroup_v2_path() {
        assert_eq!(
            own_cgroup_path("0::/system.slice/scruple-miner.service\n"),
            Some("/system.slice/scruple-miner.service".into())
        );
        assert_eq!(own_cgroup_path("12:cpu:/foo\n"), None);
    }

    #[test]
    fn root_cgroup_without_siblings_reports_no_pressure_instead_of_its_own() {
        let root = std::env::temp_dir().join(format!("scruple-idle-psi-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let sys = root.join("sys/fs/cgroup");
        let proc_self = root.join("proc/self");
        std::fs::create_dir_all(&sys).unwrap();
        std::fs::create_dir_all(&proc_self).unwrap();
        std::fs::write(proc_self.join("cgroup"), "0::/\n").unwrap();
        let pressure = sys.join("cpu.pressure");
        std::fs::write(&pressure, "some avg10=0 avg60=0 avg300=0 total=0\n").unwrap();
        let mut psi = PsiSampler::new(&sys, &proc_self.join("cgroup"));
        assert_eq!(psi.sample(Duration::from_secs(1)), None);
        std::fs::write(&pressure, "some avg10=90 avg60=0 avg300=0 total=900000\n").unwrap();
        assert_eq!(psi.sample(Duration::from_secs(1)), None);

        std::fs::write(proc_self.join("cgroup"), "0::/miner.scope\n").unwrap();
        std::fs::create_dir_all(sys.join("miner.scope")).unwrap();
        std::fs::write(sys.join("miner.scope/cpu.pressure"), "some total=0\n").unwrap();
        let mut psi = PsiSampler::new(&sys, &proc_self.join("cgroup"));
        assert_eq!(psi.sample(Duration::from_secs(1)), None);
        std::fs::write(sys.join("miner.scope/cpu.pressure"), "some total=900000\n").unwrap();
        assert_eq!(psi.sample(Duration::from_secs(1)), None);

        std::fs::create_dir_all(sys.join("other.scope")).unwrap();
        std::fs::write(sys.join("other.scope/cpu.pressure"), "some total=0\n").unwrap();
        let mut psi = PsiSampler::new(&sys, &proc_self.join("cgroup"));
        assert_eq!(psi.sample(Duration::from_secs(1)), None);
        std::fs::write(sys.join("other.scope/cpu.pressure"), "some total=250000\n").unwrap();
        assert_eq!(psi.sample(Duration::from_secs(1)), Some(25.0));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn sibling_walk_excludes_own_cgroup_at_every_level() {
        let root = std::env::temp_dir().join(format!("scruple-idle-cg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for d in [
            "user.slice",
            "system.slice/scruple-miner.service",
            "system.slice/sshd.service",
            "machine.slice",
        ] {
            std::fs::create_dir_all(root.join(d)).unwrap();
            std::fs::write(root.join(d).join("cpu.pressure"), "some total=1\n").unwrap();
        }
        std::fs::write(root.join("system.slice/cpu.pressure"), "some total=1\n").unwrap();
        let found = sibling_pressure_files(&root, "/system.slice/scruple-miner.service");
        let rel: Vec<String> = found
            .iter()
            .map(|p| p.strip_prefix(&root).unwrap().to_string_lossy().to_string())
            .collect();
        assert_eq!(
            rel,
            vec![
                "machine.slice/cpu.pressure",
                "system.slice/sshd.service/cpu.pressure",
                "user.slice/cpu.pressure",
            ]
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn temp_reader_prefers_package_sensor_over_core_and_returns_crit() {
        let root = std::env::temp_dir().join(format!("scruple-idle-hw-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dev = root.join("hwmon6");
        std::fs::create_dir_all(&dev).unwrap();
        let w = |f: &str, v: &str| std::fs::write(dev.join(f), v).unwrap();
        w("name", "coretemp\n");
        w("temp1_label", "Package id 0\n");
        w("temp1_input", "58000\n");
        w("temp1_crit", "100000\n");
        w("temp2_label", "Core 0\n");
        w("temp2_input", "90000\n");
        let other = root.join("hwmon1");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join("name"), "nvme\n").unwrap();
        std::fs::write(other.join("temp1_input"), "99000\n").unwrap();
        assert_eq!(read_cpu_temp_in(&root), Some((58.0, Some(100.0))));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn bogus_crit_values_are_ignored_and_garbage_input_is_skipped() {
        let root = std::env::temp_dir().join(format!("scruple-idle-hw3-{}", std::process::id()));
        type Reading = Option<(f64, Option<f64>)>;
        let cases: [(&str, &str, Reading); 8] = [
            ("60000", "0", Some((60.0, None))),
            ("60000", "29999", Some((60.0, None))),
            ("60000", "51999", Some((60.0, None))),
            ("60000", "52000", Some((60.0, Some(52.0)))),
            ("60000", "85000", Some((60.0, Some(85.0)))),
            ("60000", "125001", Some((60.0, None))),
            ("60000", "garbage", Some((60.0, None))),
            ("NaN", "85000", None),
        ];
        for (input, crit, want) in cases {
            let _ = std::fs::remove_dir_all(&root);
            let dev = root.join("hwmon2");
            std::fs::create_dir_all(&dev).unwrap();
            std::fs::write(dev.join("name"), "coretemp\n").unwrap();
            std::fs::write(dev.join("temp1_label"), "Package id 0\n").unwrap();
            std::fs::write(dev.join("temp1_input"), format!("{input}\n")).unwrap();
            std::fs::write(dev.join("temp1_crit"), format!("{crit}\n")).unwrap();
            assert_eq!(read_cpu_temp_in(&root), want, "input {input} crit {crit}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn throttling_on_the_second_package_is_seen() {
        let root = std::env::temp_dir().join(format!("scruple-idle-tt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let write = |cpu: u32, pkg: u32, package_ms: u64, core_ms: u64| {
            let dir = root.join(format!("cpu{cpu}"));
            std::fs::create_dir_all(dir.join("thermal_throttle")).unwrap();
            std::fs::create_dir_all(dir.join("topology")).unwrap();
            std::fs::write(dir.join("topology/physical_package_id"), format!("{pkg}\n")).unwrap();
            let tt = dir.join("thermal_throttle");
            std::fs::write(
                tt.join("package_throttle_total_time_ms"),
                format!("{package_ms}\n"),
            )
            .unwrap();
            std::fs::write(
                tt.join("core_throttle_total_time_ms"),
                format!("{core_ms}\n"),
            )
            .unwrap();
        };
        for cpu in 0..2 {
            write(cpu, 0, 50_000, 0);
        }
        for cpu in 2..4 {
            write(cpu, 1, 1_000, 0);
        }
        std::fs::create_dir_all(root.join("cpufreq")).unwrap();
        let prev = read_throttle_sample_in(&root).unwrap();
        for cpu in 2..4 {
            write(cpu, 1, 1_600, 0);
        }
        let cur = read_throttle_sample_in(&root).unwrap();
        let f = super::super::throttled_time_fraction(prev, cur, 1000.0);
        assert!((f - 0.3).abs() < 1e-9, "{f}");
        assert_eq!(super::super::throttle_fraction(f), 0.6);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn temp_reader_uses_tctl_and_none_without_sensor() {
        let root = std::env::temp_dir().join(format!("scruple-idle-hw2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(read_cpu_temp_in(&root), None);
        let dev = root.join("hwmon5");
        std::fs::create_dir_all(&dev).unwrap();
        std::fs::write(dev.join("name"), "k10temp\n").unwrap();
        std::fs::write(dev.join("temp1_label"), "Tctl\n").unwrap();
        std::fs::write(dev.join("temp1_input"), "88250\n").unwrap();
        assert_eq!(read_cpu_temp_in(&root), Some((88.25, None)));
        let _ = std::fs::remove_dir_all(&root);
    }
}
