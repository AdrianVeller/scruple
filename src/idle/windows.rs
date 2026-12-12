use std::time::Duration;

use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::System::Power::{
    CallNtPowerInformation, ProcessorInformation, PROCESSOR_POWER_INFORMATION,
};
use windows_sys::Win32::System::SystemInformation::GetSystemInfo;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, GetProcessTimes, GetSystemTimes, SetThreadPriority,
    THREAD_PRIORITY_IDLE,
};

use super::{CpuTimes, Thermal};

pub fn filetime_to_u64(ft: FILETIME) -> u64 {
    (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)
}

pub fn busy_from_times(idle: u64, kernel: u64, user: u64, own: u64) -> CpuTimes {
    let total = kernel + user;
    let busy_all = total.saturating_sub(idle);
    CpuTimes {
        busy: super::exclude_own_busy(busy_all, own),
        total,
    }
}

pub fn clock_limit_loss(limit_mhz: &[u32], max_mhz: &[u32]) -> Option<f64> {
    if limit_mhz.len() != max_mhz.len() {
        return None;
    }
    limit_mhz
        .iter()
        .zip(max_mhz)
        .filter(|(_, max)| **max > 0)
        .map(|(lim, max)| 1.0 - (f64::from(*lim.min(max)) / f64::from(*max)).min(1.0))
        .reduce(f64::max)
}

pub fn throttle_from_mhz(limit_mhz: &[u32], max_mhz: &[u32]) -> Option<f64> {
    clock_limit_loss(limit_mhz, max_mhz).map(super::severity_to_throttle_time)
}

fn own_process_time() -> Option<u64> {
    let mut creation = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let mut exit = creation;
    let mut kernel = creation;
    let mut user = creation;
    let ok = unsafe {
        GetProcessTimes(
            GetCurrentProcess(),
            &mut creation,
            &mut exit,
            &mut kernel,
            &mut user,
        )
    };
    if ok == 0 {
        return None;
    }
    Some(filetime_to_u64(kernel) + filetime_to_u64(user))
}

fn cpu_count() -> usize {
    let mut info = unsafe { std::mem::zeroed() };
    unsafe { GetSystemInfo(&mut info) };
    (info.dwNumberOfProcessors as usize).max(1)
}

fn processor_power(cpus: usize) -> Option<Vec<PROCESSOR_POWER_INFORMATION>> {
    let mut buf: Vec<PROCESSOR_POWER_INFORMATION> = vec![unsafe { std::mem::zeroed() }; cpus];
    let bytes = (cpus * std::mem::size_of::<PROCESSOR_POWER_INFORMATION>()) as u32;
    let rc = unsafe {
        CallNtPowerInformation(
            ProcessorInformation,
            std::ptr::null(),
            0,
            buf.as_mut_ptr().cast(),
            bytes,
        )
    };
    (rc == 0).then_some(buf)
}

pub struct Platform {
    cpus: usize,
    last_own: u64,
}

impl Platform {
    pub fn new() -> Self {
        Self {
            cpus: cpu_count(),
            last_own: 0,
        }
    }

    pub fn cpu_times(&mut self) -> Option<CpuTimes> {
        let mut idle = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let mut kernel = idle;
        let mut user = idle;
        let ok = unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) };
        if ok == 0 {
            return None;
        }
        let own = own_or_previous(own_process_time(), &mut self.last_own);
        Some(busy_from_times(
            filetime_to_u64(idle),
            filetime_to_u64(kernel),
            filetime_to_u64(user),
            own,
        ))
    }

    pub fn pressure_percent(&mut self, _elapsed: Duration) -> Option<f64> {
        None
    }

    pub fn thermal(&mut self, _elapsed: Duration) -> Thermal {
        let throttle = processor_power(self.cpus).and_then(|p| {
            let lim: Vec<u32> = p.iter().map(|x| x.MhzLimit).collect();
            let max: Vec<u32> = p.iter().map(|x| x.MaxMhz).collect();
            throttle_from_mhz(&lim, &max)
        });
        Thermal {
            temp_c: None,
            tjmax_c: None,
            throttle,
        }
    }
}

pub fn own_or_previous(sample: Option<u64>, last: &mut u64) -> u64 {
    if let Some(v) = sample {
        *last = v;
    }
    *last
}

pub fn lower_thread_priority() {
    unsafe {
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_IDLE);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filetime_combines_high_and_low() {
        let ft = FILETIME {
            dwLowDateTime: 5,
            dwHighDateTime: 1,
        };
        assert_eq!(filetime_to_u64(ft), (1u64 << 32) + 5);
    }

    #[test]
    fn busy_excludes_idle_and_own_time() {
        let t = busy_from_times(600, 700, 300, 100);
        assert_eq!(t.total, 1000);
        assert_eq!(t.busy, 300);
        let over = busy_from_times(900, 800, 200, 500);
        assert_eq!(over.busy, 0);
    }

    #[test]
    fn clock_limit_loss_is_largest_cap_against_max() {
        assert_eq!(clock_limit_loss(&[3000, 3000], &[3000, 3000]), Some(0.0));
        let t = clock_limit_loss(&[3000, 1500], &[3000, 3000]).unwrap();
        assert!((t - 0.5).abs() < 1e-9);
        assert_eq!(clock_limit_loss(&[], &[]), None);
        assert_eq!(clock_limit_loss(&[1, 2], &[1]), None);
        assert_eq!(clock_limit_loss(&[3000, 3000], &[0, 0]), None);
        assert_eq!(clock_limit_loss(&[1500, 3000], &[0, 3000]), Some(0.0));
    }

    #[test]
    fn clock_caps_scale_speed_through_the_shared_severity_table() {
        for (severity, speed) in super::super::SEVERITY_SPEED_TABLE {
            let limit = (3000.0 * (1.0 - severity)).round() as u32;
            let t = throttle_from_mhz(&[3000, limit], &[3000, 3000]).unwrap();
            assert_eq!(
                super::super::speed_for_throttle_time(t),
                speed,
                "{severity}"
            );
        }
        assert_eq!(throttle_from_mhz(&[3000], &[0]), None);
    }

    #[test]
    fn failed_own_time_keeps_the_previous_sample() {
        let mut last = 0;
        assert_eq!(own_or_previous(Some(400), &mut last), 400);
        assert_eq!(own_or_previous(None, &mut last), 400);
        assert_eq!(own_or_previous(Some(500), &mut last), 500);
        let a = busy_from_times(600, 700, 300, 400);
        let b = busy_from_times(700, 900, 400, own_or_previous(None, &mut last));
        let load = super::super::foreign_load(a, b).unwrap();
        assert!(load < 1.0, "{load}");
        assert!(own_process_time().is_some());
    }

    #[test]
    fn own_spinning_is_not_counted_as_foreign_load() {
        let mut p = Platform::new();
        let raw = || {
            let mut idle = FILETIME {
                dwLowDateTime: 0,
                dwHighDateTime: 0,
            };
            let mut kernel = idle;
            let mut user = idle;
            unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) };
            filetime_to_u64(kernel) + filetime_to_u64(user) - filetime_to_u64(idle)
        };
        let before = p.cpu_times().unwrap();
        let raw_before = raw();
        let own_before = own_process_time().unwrap();
        let threads: Vec<_> = (0..4)
            .map(|_| {
                std::thread::spawn(|| {
                    lower_thread_priority();
                    let start = std::time::Instant::now();
                    let mut x = 0u64;
                    while start.elapsed() < Duration::from_millis(1500) {
                        x = std::hint::black_box(x.wrapping_mul(31).wrapping_add(7));
                    }
                    x
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let after = p.cpu_times().unwrap();
        let raw_busy = raw() - raw_before;
        let own = own_process_time().unwrap() - own_before;
        let reported = after.busy - before.busy;
        assert!(own > 0);
        assert!(
            reported + own * 8 / 10 <= raw_busy,
            "own {own} raw {raw_busy} reported {reported} total {}",
            after.total - before.total
        );
    }

    #[test]
    fn live_system_times_are_readable() {
        let mut p = Platform::new();
        assert!(p.cpu_times().expect("GetSystemTimes").total > 0);
    }
}
