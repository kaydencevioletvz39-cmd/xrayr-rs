//! System status sampling (CPU / memory / disk / uptime). Port of `common/serverstatus`.

use std::sync::{Mutex, OnceLock};
use sysinfo::{Disks, System};

static SYS: OnceLock<Mutex<System>> = OnceLock::new();

#[derive(Debug, Clone, Copy, Default)]
pub struct SystemInfo {
    pub cpu: f64,
    pub mem: f64,
    pub disk: f64,
    pub uptime: u64,
    pub mem_total: u64,
    pub mem_used: u64,
    pub swap_total: u64,
    pub swap_used: u64,
    pub disk_total: u64,
    pub disk_used: u64,
}

/// Sample the current system status. Percentages are in the 0..=100 range.
pub fn get_system_info() -> SystemInfo {
    let sys_lock = SYS.get_or_init(|| Mutex::new(System::new_all()));
    let mut sys = match sys_lock.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    sys.refresh_cpu();
    sys.refresh_memory();

    let cpu = sys.global_cpu_info().cpu_usage() as f64;
    let mem_total = sys.total_memory();
    let mem_used = sys.used_memory();
    let swap_total = sys.total_swap();
    let swap_used = sys.used_swap();
    let mem = if sys.total_memory() > 0 {
        sys.used_memory() as f64 * 100.0 / sys.total_memory() as f64
    } else {
        0.0
    };

    let disks = Disks::new_with_refreshed_list();
    let mut total: u64 = 0;
    let mut available: u64 = 0;
    for d in disks.list() {
        total += d.total_space();
        available += d.available_space();
    }
    let disk = if total > 0 {
        (total.saturating_sub(available)) as f64 * 100.0 / total as f64
    } else {
        0.0
    };

    SystemInfo {
        cpu,
        mem,
        disk,
        uptime: System::uptime(),
        mem_total,
        mem_used,
        swap_total,
        swap_used,
        disk_total: total,
        disk_used: total.saturating_sub(available),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn samples_are_in_range() {
        let info = get_system_info();
        assert!((0.0..=100.0).contains(&info.cpu));
        assert!((0.0..=100.0).contains(&info.mem));
        assert!((0.0..=100.0).contains(&info.disk));
    }
}
