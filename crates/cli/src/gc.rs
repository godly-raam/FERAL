use std::path::Path;
use std::time::{Duration, SystemTime};

use harness_core::HarnessError;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct GcTotals {
    pub items: usize,
    pub bytes: u64,
}

pub fn run(days: u64, dry_run: bool) -> Result<(), HarnessError> {
    let workspace = std::env::current_dir()?;
    let temp = std::env::temp_dir();
    let report = sweep(&temp, &workspace, days, dry_run)?;
    let action = if dry_run { "reclaimable" } else { "reclaimed" };
    let verb = if dry_run { "dry-run:" } else { "removed:" };
    println!(
        "gc {verb} {} stale item(s), {} {action}",
        report.items,
        human_bytes(report.bytes)
    );
    Ok(())
}

pub fn sweep(
    temp: &Path,
    workspace: &Path,
    days: u64,
    dry_run: bool,
) -> Result<GcTotals, HarnessError> {
    let cutoff = SystemTime::now()
        .checked_sub(Duration::from_secs(days.saturating_mul(24 * 60 * 60)))
        .unwrap_or(SystemTime::UNIX_EPOCH);
    let mut totals = GcTotals::default();
    if let Ok(entries) = std::fs::read_dir(temp) {
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            if !name.starts_with("feral-") || !entry.path().is_dir() {
                continue;
            }
            reclaim_if_stale(&path, cutoff, dry_run, &mut totals);
        }
    }
    let target = workspace.join("target");
    if target.exists() {
        for relative in ["debug/incremental", "debug/deps"] {
            let dir = target.join(relative);
            if dir.exists() {
                sweep_target_dir(&dir, cutoff, dry_run, &mut totals);
            }
        }
    }
    Ok(totals)
}

fn sweep_target_dir(dir: &Path, cutoff: SystemTime, dry_run: bool, totals: &mut GcTotals) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if metadata.file_type().is_symlink() {
            continue;
        }
        let stale = metadata
            .modified()
            .map(|modified| modified <= cutoff)
            .unwrap_or(false);
        if stale {
            reclaim_if_stale(&path, cutoff, dry_run, totals);
        } else if metadata.is_dir() {
            sweep_target_dir(&path, cutoff, dry_run, totals);
        }
    }
}

fn reclaim_if_stale(path: &Path, cutoff: SystemTime, dry_run: bool, totals: &mut GcTotals) {
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return;
    };
    if metadata.file_type().is_symlink() {
        return;
    }
    let Ok(modified) = metadata.modified() else {
        return;
    };
    if modified > cutoff {
        return;
    }
    let bytes = size_of(path);
    let removed = if dry_run {
        true
    } else if metadata.is_dir() {
        std::fs::remove_dir_all(path).is_ok()
    } else {
        std::fs::remove_file(path).is_ok()
    };
    if removed {
        totals.items += 1;
        totals.bytes = totals.bytes.saturating_add(bytes);
    }
}

fn size_of(path: &Path) -> u64 {
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return 0;
    };
    if metadata.is_file() {
        return metadata.len();
    }
    if !metadata.is_dir() {
        return 0;
    }
    let mut total = 0u64;
    if let Ok(entries) = std::fs::read_dir(path) {
        for entry in entries.flatten() {
            total = total.saturating_add(size_of(&entry.path()));
        }
    }
    total
}

pub fn human_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let value = bytes as f64;
    if value >= GB {
        format!("{:.2} GB", value / GB)
    } else if value >= MB {
        format!("{:.2} MB", value / MB)
    } else if value >= KB {
        format!("{:.2} KB", value / KB)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn human_bytes_reports_mb_and_gb() {
        assert_eq!(human_bytes(5 * 1024 * 1024), "5.00 MB");
        assert_eq!(human_bytes(2 * 1024 * 1024 * 1024), "2.00 GB");
    }

    #[test]
    fn sweep_ignores_non_feral_temp_dirs() {
        let root = std::env::temp_dir().join(format!("feral-gc-test-{}", uuid::Uuid::new_v4()));
        let temp = root.join("tmp");
        let workspace = root.join("workspace");
        std::fs::create_dir_all(temp.join("feral-stale")).expect("temp");
        std::fs::create_dir_all(temp.join("other-stale")).expect("other");
        std::fs::create_dir_all(&workspace).expect("workspace");
        let totals = sweep(&temp, &workspace, 0, false).expect("sweep");
        assert_eq!(totals.items, 1);
        assert!(!temp.join("feral-stale").exists());
        assert!(temp.join("other-stale").exists());
        let _ = std::fs::remove_dir_all(&root);
    }
}
