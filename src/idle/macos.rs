use std::time::Duration;

use super::{CpuTimes, Thermal};

const NOMINAL: u64 = 0;
const THERMAL_NOTIFY_KEY: &[u8] = b"com.apple.system.thermalpressurelevel\0";
const MICROS_PER_SEC: u64 = 1_000_000;

extern "C" {
    static mach_task_self_: libc::mach_port_t;
    fn mach_host_self() -> libc::mach_port_t;
    fn notify_register_check(name: *const libc::c_char, out_token: *mut libc::c_int) -> u32;
    fn notify_get_state(token: libc::c_int, state: *mut u64) -> u32;
    fn notify_cancel(token: libc::c_int) -> u32;
    fn mach_port_deallocate(task: libc::mach_port_t, name: libc::mach_port_t) -> libc::c_int;
}

pub fn thermal_level_to_fraction(level: u64) -> f64 {
    match level {
        NOMINAL => 0.0,
        1 => 0.25,
        2 => 0.6,
        3 => 0.85,
        _ => 1.0,
    }
}

pub fn throttle_from_level(level: u64) -> f64 {
    super::severity_to_throttle_time(thermal_level_to_fraction(level))
}

pub fn busy_from_ticks(user: u64, system: u64, nice: u64, idle: u64, own: u64) -> CpuTimes {
    CpuTimes {
        busy: super::exclude_own_busy(user + system, own),
        total: user + system + nice + idle,
    }
}

pub fn micros_to_ticks(micros: u64, ticks_per_sec: u64) -> u64 {
    micros.saturating_mul(ticks_per_sec) / MICROS_PER_SEC
}

fn own_cpu_micros() -> Option<u64> {
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) } != 0 {
        return None;
    }
    let micros = |t: libc::timeval| t.tv_sec as u64 * MICROS_PER_SEC + t.tv_usec as u64;
    Some(micros(usage.ru_utime) + micros(usage.ru_stime))
}

fn host_ticks(host: libc::mach_port_t) -> Option<[u64; 4]> {
    let mut info = libc::host_cpu_load_info {
        cpu_ticks: [0; libc::CPU_STATE_MAX as usize],
    };
    let mut count = libc::HOST_CPU_LOAD_INFO_COUNT;
    let rc = unsafe {
        libc::host_statistics(
            host,
            libc::HOST_CPU_LOAD_INFO,
            (&mut info as *mut libc::host_cpu_load_info).cast::<libc::integer_t>(),
            &mut count,
        )
    };
    if rc != 0 {
        return None;
    }
    let t = |i: libc::c_int| u64::from(info.cpu_ticks[i as usize]);
    Some([
        t(libc::CPU_STATE_USER),
        t(libc::CPU_STATE_SYSTEM),
        t(libc::CPU_STATE_NICE),
        t(libc::CPU_STATE_IDLE),
    ])
}

fn thermal_level(token: libc::c_int) -> Option<u64> {
    let mut state = 0u64;
    let rc = unsafe { notify_get_state(token, &mut state) };
    (rc == 0).then_some(state)
}

pub struct Platform {
    host: libc::mach_port_t,
    ticks_per_sec: u64,
    last_own_ticks: u64,
    thermal_token: Option<libc::c_int>,
}

impl Platform {
    pub fn new() -> Self {
        let mut token: libc::c_int = 0;
        let rc = unsafe { notify_register_check(THERMAL_NOTIFY_KEY.as_ptr().cast(), &mut token) };
        let ticks_per_sec = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        Self {
            host: unsafe { mach_host_self() },
            ticks_per_sec: u64::try_from(ticks_per_sec).unwrap_or(100).max(1),
            last_own_ticks: 0,
            thermal_token: (rc == 0).then_some(token),
        }
    }

    pub fn cpu_times(&mut self) -> Option<CpuTimes> {
        let [user, system, nice, idle] = host_ticks(self.host)?;
        if let Some(micros) = own_cpu_micros() {
            self.last_own_ticks = micros_to_ticks(micros, self.ticks_per_sec);
        }
        Some(busy_from_ticks(
            user,
            system,
            nice,
            idle,
            self.last_own_ticks,
        ))
    }

    pub fn pressure_percent(&mut self, _elapsed: Duration) -> Option<f64> {
        None
    }

    pub fn thermal(&mut self, _elapsed: Duration) -> Thermal {
        let level = self.thermal_token.and_then(thermal_level);
        Thermal {
            temp_c: None,
            tjmax_c: None,
            throttle: level.map(throttle_from_level),
        }
    }
}

impl Drop for Platform {
    fn drop(&mut self) {
        unsafe {
            if let Some(t) = self.thermal_token {
                notify_cancel(t);
            }
            mach_port_deallocate(mach_task_self_, self.host);
        }
    }
}

pub fn lower_thread_priority() {
    unsafe {
        libc::setpriority(libc::PRIO_DARWIN_THREAD, 0, libc::PRIO_DARWIN_BG);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    extern "C" {
        fn mach_port_get_refs(
            task: libc::mach_port_t,
            name: libc::mach_port_t,
            right: libc::c_uint,
            refs: *mut libc::c_uint,
        ) -> libc::c_int;
    }

    const MACH_PORT_RIGHT_SEND: libc::c_uint = 0;

    fn host_send_refs() -> u32 {
        unsafe {
            let host = mach_host_self();
            let mut refs = 0;
            let rc = mach_port_get_refs(mach_task_self_, host, MACH_PORT_RIGHT_SEND, &mut refs);
            assert_eq!(rc, 0);
            mach_port_deallocate(mach_task_self_, host);
            refs
        }
    }

    #[test]
    fn thermal_levels_map_to_rising_fractions() {
        let f: Vec<f64> = (0..=5).map(thermal_level_to_fraction).collect();
        assert_eq!(f[0], 0.0);
        assert!(f.windows(2).all(|w| w[0] <= w[1]));
        assert_eq!(f[4], 1.0);
        assert_eq!(f[5], 1.0);
    }

    #[test]
    fn thermal_levels_scale_speed_through_the_shared_severity_table() {
        let speed = |level| super::super::speed_for_throttle_time(throttle_from_level(level));
        let levels_by_severity = [(0.0, 0), (0.25, 1), (1.0, 4)];
        for (severity, level) in levels_by_severity {
            let want = super::super::SEVERITY_SPEED_TABLE
                .iter()
                .find(|(s, _)| *s == severity)
                .unwrap()
                .1;
            assert_eq!(speed(level), want, "level {level}");
        }
        assert!((1..=4).all(|l| speed(l) < speed(l - 1)));
        let _platform = super::super::PLATFORM_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut p = Platform::new();
        let t = p.thermal(Duration::from_secs(1)).throttle.unwrap();
        assert!(t <= super::super::severity_to_throttle_time(1.0));
    }

    #[test]
    fn nice_and_own_ticks_are_not_busy() {
        let t = busy_from_ticks(100, 50, 400, 450, 0);
        assert_eq!(t.busy, 150);
        assert_eq!(t.total, 1000);
        assert_eq!(busy_from_ticks(100, 50, 400, 450, 120).busy, 30);
        assert_eq!(busy_from_ticks(100, 50, 400, 450, 900).busy, 0);
        assert_eq!(micros_to_ticks(1_500_000, 100), 150);
    }

    #[test]
    fn own_hashing_is_not_counted_as_foreign_load() {
        let _platform = super::super::PLATFORM_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut p = Platform::new();
        let before = p.cpu_times().unwrap();
        let own_before = own_cpu_micros().unwrap();
        let raw_before = host_ticks(p.host).unwrap();
        let spin = |_| {
            std::thread::spawn(|| {
                lower_thread_priority();
                let start = Instant::now();
                let mut x = 0u64;
                while start.elapsed() < Duration::from_millis(1500) {
                    x = std::hint::black_box(x.wrapping_mul(31).wrapping_add(7));
                }
                x
            })
        };
        let threads: Vec<_> = (0..4).map(spin).collect();
        for t in threads {
            t.join().unwrap();
        }
        let after = p.cpu_times().unwrap();
        let raw_after = host_ticks(p.host).unwrap();
        let own_ticks = micros_to_ticks(own_cpu_micros().unwrap() - own_before, p.ticks_per_sec);
        let raw_busy = (raw_after[0] + raw_after[1]) - (raw_before[0] + raw_before[1]);
        let reported_busy = after.busy - before.busy;
        assert!(own_ticks > 0);
        assert!(
            reported_busy + own_ticks * 8 / 10 <= raw_busy,
            "own {own_ticks} raw {raw_busy} reported {reported_busy}"
        );
    }

    #[test]
    fn background_tier_is_set_on_the_calling_thread() {
        let level = std::thread::spawn(|| {
            lower_thread_priority();
            unsafe { libc::getpriority(libc::PRIO_DARWIN_THREAD, 0) }
        })
        .join()
        .unwrap();
        assert_ne!(level, 0);
        assert_eq!(unsafe { libc::getpriority(libc::PRIO_DARWIN_THREAD, 0) }, 0);
    }

    #[test]
    fn sampling_does_not_leak_host_port_rights() {
        let _platform = super::super::PLATFORM_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let baseline = host_send_refs();
        let mut p = Platform::new();
        for _ in 0..100 {
            assert!(p.cpu_times().is_some());
        }
        assert!(
            host_send_refs() <= baseline + 1,
            "{} vs {baseline}",
            host_send_refs()
        );
        drop(p);
        assert_eq!(host_send_refs(), baseline);
        for _ in 0..100 {
            Platform::new().cpu_times();
        }
        assert_eq!(host_send_refs(), baseline);
    }

    #[test]
    fn live_host_ticks_and_load_are_readable() {
        let _platform = super::super::PLATFORM_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut p = Platform::new();
        let t = p.cpu_times().expect("host_statistics");
        assert!(t.total > 0);
        assert!(p.pressure_percent(Duration::from_secs(1)).is_none());
        assert!(p.thermal(Duration::from_secs(1)).throttle.is_some());
    }
}
