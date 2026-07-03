use serde::{Deserialize, Serialize};
use sysinfo::System;
use tauri::State;

use crate::commands::analysis::JobStore;
use crate::models::SystemMetrics;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemInfo {
    pub os: String,
    pub os_version: String,
    pub arch: String,
    pub sandbox_mode: String,
    pub features: Vec<String>,
    pub jobs_analyzed: u64,
    pub alastor_version: String,
}

#[tauri::command]
pub async fn get_system_info(state: State<'_, JobStore>) -> Result<SystemInfo, String> {
    let isolation = crate::isolation::preflight_isolation().await?;
    let features = isolation
        .providers
        .iter()
        .filter(|p| p.available)
        .map(|p| p.label.clone())
        .collect();

    let jobs_analyzed = {
        state.lock()
            .map(|store| store.values().filter(|j| matches!(j.status, crate::models::JobStatus::Done)).count() as u64)
            .unwrap_or(0)
    };

    let os_version = get_os_version();

    Ok(SystemInfo {
        os: std::env::consts::OS.to_string(),
        os_version,
        arch: std::env::consts::ARCH.to_string(),
        sandbox_mode: if isolation.dynamic_ready {
            "isolated_dynamic".to_string()
        } else {
            "static_only".to_string()
        },
        features,
        jobs_analyzed,
        alastor_version: "2.1.0".to_string(),
    })
}

#[tauri::command]
pub async fn get_system_metrics(state: State<'_, JobStore>) -> Result<SystemMetrics, String> {
    let mut sys = System::new_all();
    sys.refresh_all();

    let cpu_usage = sys.global_cpu_usage();
    let memory_used_mb = sys.used_memory() / 1024 / 1024;
    let memory_total_mb = sys.total_memory() / 1024 / 1024;

    let (jobs_analyzed, active_job, engine_status) = {
        let store = state.lock().map_err(|_| "Job store unavailable".to_string())?;
        let done_count = store.values()
            .filter(|j| matches!(j.status, crate::models::JobStatus::Done))
            .count() as u64;
        let active = store.values().any(|j| matches!(j.status,
            crate::models::JobStatus::Bootstrapping |
            crate::models::JobStatus::StaticScan |
            crate::models::JobStatus::Executing |
            crate::models::JobStatus::MemoryDump |
            crate::models::JobStatus::Teardown
        ));
        let status_str = if active {
            // Get the most recent active job's status string
            store.values()
                .filter(|j| matches!(j.status,
                    crate::models::JobStatus::Bootstrapping |
                    crate::models::JobStatus::StaticScan |
                    crate::models::JobStatus::Executing
                ))
                .next()
                .map(|j| format!("{:?}", j.status))
                .unwrap_or_else(|| "Scanning".into())
        } else {
            "Standby".into()
        };
        (done_count, active, status_str)
    };

    Ok(SystemMetrics {
        cpu_usage,
        memory_used_mb,
        memory_total_mb,
        jobs_analyzed,
        active_job,
        engine_status,
    })
}

fn get_os_version() -> String {
    #[cfg(target_os = "windows")]
    {
        get_windows_version()
    }
    #[cfg(not(target_os = "windows"))]
    {
        // Use sysinfo for non-Windows
        System::os_version().unwrap_or_else(|| "Unknown".to_string())
    }
}

#[cfg(target_os = "windows")]
fn get_windows_version() -> String {
    use winreg::enums::*;
    use winreg::RegKey;

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    if let Ok(key) = hklm.open_subkey("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion") {
        let product_name: String = key.get_value("ProductName").unwrap_or_else(|_| "Windows".to_string());
        let build: String = key.get_value("CurrentBuildNumber").unwrap_or_else(|_| "".to_string());
        let display_version: String = key.get_value("DisplayVersion").unwrap_or_else(|_| "".to_string());

        // Windows 11 detection (build >= 22000)
        let build_num: u32 = build.parse().unwrap_or(0);
        if build_num >= 22000 {
            return format!("Windows 11 {} (Build {})", display_version, build);
        } else if build_num >= 10240 {
            return format!("Windows 10 {} (Build {})", display_version, build);
        }
        return format!("{} (Build {})", product_name, build);
    }
    "Windows (version unknown)".to_string()
}
