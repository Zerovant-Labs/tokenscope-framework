//! Linux cgroup v2 limits for worker processes, written so every step takes the delegated parent
//! directory as a parameter. A directory of plain files stands in for the kernel's cgroup
//! filesystem in tests: the code only creates directories, reads and writes the control files, and
//! removes the directory.
//!
//! **Real cgroup enforcement is untested on the development host (macOS).** Only the file protocol
//! is tested, against a fake directory.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// The mount point of the unified hierarchy.
pub const CGROUP_MOUNT: &str = "/sys/fs/cgroup";

/// A cgroup directory the current user may create children in, with the controllers enabled for
/// those children.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegatedCgroup {
    dir: PathBuf,
    controllers: BTreeSet<String>,
}

/// One worker's child cgroup. Removed on drop.
#[derive(Debug)]
pub struct WorkerCgroup {
    dir: PathBuf,
}

impl DelegatedCgroup {
    /// The user's own cgroup directory from the text of `/proc/self/cgroup` (the `0::` line) under
    /// `mount`. `None` for a cgroup v1 or hybrid layout without a `0::` line.
    pub fn locate(proc_self_cgroup: &str, mount: &Path) -> Option<PathBuf> {
        let line = proc_self_cgroup.lines().find(|l| l.starts_with("0::"))?;
        let relative = line
            .trim_start_matches("0::")
            .trim()
            .trim_start_matches('/');
        if relative.split('/').any(|part| part == "..") {
            return None;
        }
        Some(mount.join(relative))
    }

    /// Check `dir` as the parent of worker cgroups: it must have `cgroup.controllers`, and a probe
    /// child must be creatable and removable. Controllers named in `cgroup.controllers` but not yet
    /// enabled in `cgroup.subtree_control` are asked for (`+name`); the ones that end up enabled are
    /// what [`controllers`](Self::controllers) reports. `Err` says what was missing.
    pub fn detect(dir: &Path) -> Result<Self, String> {
        let available = std::fs::read_to_string(dir.join("cgroup.controllers"))
            .map_err(|e| format!("{}: no cgroup.controllers ({e})", dir.display()))?;
        let available: BTreeSet<&str> = available.split_whitespace().collect();
        let control = dir.join("cgroup.subtree_control");
        let enabled = |text: &str| -> BTreeSet<String> {
            text.split_whitespace().map(str::to_string).collect()
        };
        let mut have = enabled(&std::fs::read_to_string(&control).unwrap_or_default());
        for wanted in ["memory", "pids"] {
            if available.contains(wanted) && !have.contains(wanted) {
                // Refused with EBUSY when the cgroup has processes of its own: then it stays off.
                let _ = std::fs::write(&control, format!("+{wanted}"));
            }
        }
        have = enabled(&std::fs::read_to_string(&control).unwrap_or_default());
        let probe = dir.join(format!("tokenscope-probe-{}", std::process::id()));
        std::fs::create_dir(&probe)
            .map_err(|e| format!("{}: cannot create a child cgroup ({e})", dir.display()))?;
        remove(&probe);
        Ok(Self {
            dir: dir.to_path_buf(),
            controllers: have,
        })
    }

    /// The controllers (`memory`, `pids`, ...) enabled for children.
    pub fn controllers(&self) -> &BTreeSet<String> {
        &self.controllers
    }

    /// The delegated directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Create a child cgroup and set `memory.max` (hard) and `pids.max`, reading each back. `Err`
    /// names the limit that could not be set, with the child already removed.
    pub fn create_worker(
        &self,
        memory_bytes: Option<u64>,
        max_processes: Option<u64>,
    ) -> Result<WorkerCgroup, String> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = self.dir.join(format!(
            "tokenscope-worker-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
        let worker = WorkerCgroup { dir };
        for (controller, file, value) in [
            ("memory", "memory.max", memory_bytes),
            ("pids", "pids.max", max_processes),
        ] {
            let Some(value) = value else { continue };
            if !self.controllers.contains(controller) {
                return Err(format!(
                    "the {controller} controller is not enabled for children of {}",
                    self.dir.display()
                ));
            }
            let path = worker.dir.join(file);
            std::fs::write(&path, value.to_string())
                .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
            let back = std::fs::read_to_string(&path).unwrap_or_default();
            if back.trim() != value.to_string() {
                return Err(format!("{file} reads back `{}`, not {value}", back.trim()));
            }
        }
        Ok(worker)
    }
}

impl WorkerCgroup {
    /// The child cgroup's directory. A worker joins by writing its PID to `cgroup.procs` here.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Kill every process in the cgroup (`cgroup.kill`, Linux 5.14+). Best effort.
    pub fn kill(&self) {
        let _ = std::fs::write(self.dir.join("cgroup.kill"), "1");
    }
}

impl Drop for WorkerCgroup {
    fn drop(&mut self) {
        self.kill();
        // Processes can take a moment to leave after a kill.
        for _ in 0..20 {
            if remove(&self.dir) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
}

/// Remove a cgroup directory. The kernel removes its control files with it; a directory of plain
/// files (the test double) needs them removed first.
fn remove(dir: &Path) -> bool {
    if std::fs::remove_dir(dir).is_ok() {
        return true;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return !dir.exists();
    };
    let files_only = entries
        .flatten()
        .all(|e| e.file_type().map(|t| t.is_file()).unwrap_or(false));
    if files_only && !is_kernel_cgroupfs(dir) {
        return std::fs::remove_dir_all(dir).is_ok();
    }
    false
}

/// A path under the real mount is never force-deleted: only `rmdir` is used there.
fn is_kernel_cgroupfs(dir: &Path) -> bool {
    dir.starts_with(CGROUP_MOUNT)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake(controllers: &str, enabled: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("cgroup.controllers"), controllers).unwrap();
        std::fs::write(dir.path().join("cgroup.subtree_control"), enabled).unwrap();
        dir
    }

    #[test]
    fn the_own_cgroup_is_read_from_proc_and_a_hybrid_layout_has_none() {
        let mount = Path::new("/sys/fs/cgroup");
        assert_eq!(
            DelegatedCgroup::locate("0::/user.slice/me.service\n", mount),
            Some(mount.join("user.slice/me.service"))
        );
        assert_eq!(DelegatedCgroup::locate("4:memory:/x\n", mount), None);
        assert_eq!(DelegatedCgroup::locate("0::/../etc\n", mount), None);
    }

    #[test]
    fn a_missing_controller_fails_the_child_and_leaves_nothing_behind() {
        let none = fake("cpu", "");
        let found = DelegatedCgroup::detect(none.path()).unwrap();
        let err = found.create_worker(Some(1 << 20), None).unwrap_err();
        assert!(err.contains("memory controller"), "{err}");
        assert!(std::fs::read_dir(none.path()).unwrap().flatten().all(|e| {
            !e.file_name()
                .to_string_lossy()
                .starts_with("tokenscope-worker-")
        }));
        assert!(DelegatedCgroup::detect(&none.path().join("nope")).is_err());
    }

    #[test]
    fn a_worker_cgroup_holds_the_limits_and_is_removed_on_drop() {
        let dir = fake("memory pids", "memory pids");
        let found = DelegatedCgroup::detect(dir.path()).unwrap();
        let worker = found.create_worker(Some(1 << 20), Some(8)).unwrap();
        let path = worker.dir().to_path_buf();
        assert_eq!(
            std::fs::read_to_string(path.join("memory.max")).unwrap(),
            "1048576"
        );
        assert_eq!(std::fs::read_to_string(path.join("pids.max")).unwrap(), "8");
        drop(worker);
        assert!(!path.exists());
    }
}
