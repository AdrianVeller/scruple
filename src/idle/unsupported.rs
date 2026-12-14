use std::time::Duration;

use super::{CpuTimes, Thermal};

pub struct Platform;

impl Platform {
    pub fn new() -> Self {
        Self
    }

    pub fn cpu_times(&mut self) -> Option<CpuTimes> {
        None
    }

    pub fn pressure_percent(&mut self, _elapsed: Duration) -> Option<f64> {
        None
    }

    pub fn thermal(&mut self, _elapsed: Duration) -> Thermal {
        Thermal::default()
    }
}

pub fn lower_thread_priority() {}
