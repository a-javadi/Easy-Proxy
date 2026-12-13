//! OS-independent process ancestry tracker (Section 10.1).
//!
//! Resolves child inheritance **at process creation time** and preserves exited ancestors
//! while live descendants still reference them, so:
//! - Children stay matched even after their parent exits (launchers, shells, Electron helpers).
//! - PID reuse is handled safely via `(pid, creation_time)` keys.
//! - Config/rule reloads recompute `matched_app` across all live processes in creation order.
//! - Hot-path `lookup(pid)` is a fast map lookup with zero OS syscalls.

use std::collections::{HashMap, HashSet};
use std::sync::RwLock;

use uuid::Uuid;

use crate::config::{normalize_exe_path, AppEntry};

/// Globally unique process instance identifier surviving PID reuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProcessKey {
    pub pid: u32,
    /// Monotonic process creation timestamp (e.g., Windows FILETIME 100ns ticks).
    pub creation_time: u64,
}

/// Hot-path lookup result for a live PID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackedProc {
    pub key: ProcessKey,
    pub exe_path: String,
    pub matched_app: Option<Uuid>,
}

/// Rule matching info needed by the process tracker.
#[derive(Debug, Clone)]
pub struct TrackerRuleMap {
    /// normalized exe_path -> (app_id, include_children)
    by_path: HashMap<String, (Uuid, bool)>,
    /// app_id -> include_children
    include_children: HashMap<Uuid, bool>,
}

impl TrackerRuleMap {
    pub fn from_apps(apps: &[AppEntry]) -> Self {
        let mut by_path = HashMap::with_capacity(apps.len());
        let mut include_children = HashMap::with_capacity(apps.len());
        for app in apps {
            let norm = normalize_exe_path(&app.exe_path);
            by_path.insert(norm, (app.id, app.include_children));
            include_children.insert(app.id, app.include_children);
        }
        Self {
            by_path,
            include_children,
        }
    }

    pub fn exact_match(&self, normalized_exe: &str) -> Option<Uuid> {
        self.by_path.get(normalized_exe).map(|(id, _)| *id)
    }

    pub fn inherits_children(&self, app_id: Uuid) -> bool {
        self.include_children.get(&app_id).copied().unwrap_or(false)
    }
}

#[derive(Debug, Clone)]
struct ProcessRecord {
    key: ProcessKey,
    parent_key: Option<ProcessKey>,
    exe_path_norm: String,
    matched_app: Option<Uuid>,
    alive: bool,
}

#[derive(Default)]
struct Inner {
    records: HashMap<ProcessKey, ProcessRecord>,
    /// Currently live PID -> its creation_time
    live_by_pid: HashMap<u32, u64>,
    /// Protected/inaccessible PIDs (never match rules; cached so we never re-query them on the hot path).
    inaccessible_pids: HashSet<u32>,
    /// History of PID -> most recent known creation_times (for parent resolution when parent exited)
    pid_history: HashMap<u32, Vec<u64>>,
    rules: Option<TrackerRuleMap>,
}

pub struct ProcessTracker {
    inner: RwLock<Inner>,
}

impl Default for ProcessTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessTracker {
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(Inner::default()),
        }
    }

    /// Updates the rule table and recomputes `matched_app` for all tracked processes
    /// in creation-time order (ancestors before descendants).
    pub fn set_rules(&self, apps: &[AppEntry]) {
        let rule_map = TrackerRuleMap::from_apps(apps);
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.rules = Some(rule_map);
        recompute_all_locked(&mut guard);
    }

    /// Records a newly started (or initially snapshotted) process.
    pub fn on_process_start(
        &self,
        pid: u32,
        creation_time: u64,
        parent_pid: Option<u32>,
        exe_path: &str,
    ) {
        let norm = normalize_exe_path(exe_path);
        let key = ProcessKey { pid, creation_time };
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());

        // Resolve parent: must have creation_time strictly earlier than child (PID-reuse protection).
        let parent_key = parent_pid.and_then(|ppid| {
            if ppid == 0 || ppid == pid {
                return None;
            }
            // Prefer the currently live process with ppid if older than child.
            if let Some(&live_ct) = guard.live_by_pid.get(&ppid) {
                if live_ct < creation_time {
                    return Some(ProcessKey {
                        pid: ppid,
                        creation_time: live_ct,
                    });
                }
            }
            // Fallback: find the most recent exited instance of ppid that started before child.
            guard.pid_history.get(&ppid).and_then(|cts| {
                cts.iter()
                    .copied()
                    .filter(|&ct| ct < creation_time)
                    .max()
                    .map(|ct| ProcessKey {
                        pid: ppid,
                        creation_time: ct,
                    })
            })
        });

        let matched_app = compute_match_locked(&guard, &norm, parent_key);

        guard.records.insert(
            key,
            ProcessRecord {
                key,
                parent_key,
                exe_path_norm: norm,
                matched_app,
                alive: true,
            },
        );
        guard.inaccessible_pids.remove(&pid);
        guard.live_by_pid.insert(pid, creation_time);
        let hist = guard.pid_history.entry(pid).or_default();
        if !hist.contains(&creation_time) {
            hist.push(creation_time);
        }
    }

    /// Records process exit. Exited ancestors referenced by live descendants are preserved
    /// until their descendants exit; unreferenced exited records are garbage-collected.
    pub fn on_process_exit(&self, pid: u32, creation_time: u64) {
        let key = ProcessKey { pid, creation_time };
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());

        if let Some(rec) = guard.records.get_mut(&key) {
            rec.alive = false;
        }
        if guard.live_by_pid.get(&pid) == Some(&creation_time) {
            guard.live_by_pid.remove(&pid);
        }
        guard.inaccessible_pids.remove(&pid);

        gc_dead_locked(&mut guard);
    }

    /// Marks `pid` as protected/inaccessible so hot-path checks treat it as known (`Direct`)
    /// without repeatedly attempting `OpenProcess` or parking its SYNs.
    pub fn mark_inaccessible(&self, pid: u32) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.inaccessible_pids.insert(pid);
    }

    /// Clears a previously marked inaccessible PID (e.g., on `ProcessStop` / PID exit).
    pub fn clear_inaccessible(&self, pid: u32) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.inaccessible_pids.remove(&pid);
    }

    /// Returns `true` if `pid` is either tracked or known to be protected/inaccessible.
    pub fn is_known(&self, pid: u32) -> bool {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard.live_by_pid.contains_key(&pid) || guard.inaccessible_pids.contains(&pid)
    }

    /// Fast hot-path lookup of a live process by PID (zero OS syscalls).
    pub fn lookup(&self, pid: u32) -> Option<TrackedProc> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let &creation_time = guard.live_by_pid.get(&pid)?;
        let rec = guard.records.get(&ProcessKey { pid, creation_time })?;
        Some(TrackedProc {
            key: rec.key,
            exe_path: rec.exe_path_norm.clone(),
            matched_app: rec.matched_app,
        })
    }

    #[cfg(test)]
    pub fn total_records(&self) -> usize {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .records
            .len()
    }
}

fn compute_match_locked(
    guard: &Inner,
    exe_path_norm: &str,
    parent_key: Option<ProcessKey>,
) -> Option<Uuid> {
    let rules = guard.rules.as_ref()?;
    // 1. Exact exe_path match takes precedence.
    if let Some(app_id) = rules.exact_match(exe_path_norm) {
        return Some(app_id);
    }
    // 2. Otherwise inherit parent's matched_app if that app enables `include_children`.
    let pkey = parent_key?;
    let parent = guard.records.get(&pkey)?;
    let parent_app = parent.matched_app?;
    if rules.inherits_children(parent_app) {
        Some(parent_app)
    } else {
        None
    }
}

fn recompute_all_locked(guard: &mut Inner) {
    let mut keys: Vec<ProcessKey> = guard.records.keys().copied().collect();
    keys.sort_by_key(|k| k.creation_time);

    for key in keys {
        let Some((exe_norm, parent_key)) = guard
            .records
            .get(&key)
            .map(|r| (r.exe_path_norm.clone(), r.parent_key))
        else {
            continue;
        };
        let matched = compute_match_locked(guard, &exe_norm, parent_key);
        if let Some(rec) = guard.records.get_mut(&key) {
            rec.matched_app = matched;
        }
    }
}

/// Removes exited process records that have no live descendants referencing them.
fn gc_dead_locked(guard: &mut Inner) {
    let mut needed: HashSet<ProcessKey> = HashSet::new();
    for rec in guard.records.values() {
        if !rec.alive {
            continue;
        }
        let mut cur = Some(rec.key);
        while let Some(k) = cur {
            if !needed.insert(k) {
                break;
            }
            cur = guard.records.get(&k).and_then(|r| r.parent_key);
        }
    }

    guard.records.retain(|k, _| needed.contains(k));
    guard.pid_history.retain(|pid, cts| {
        cts.retain(|ct| {
            needed.contains(&ProcessKey {
                pid: *pid,
                creation_time: *ct,
            })
        });
        !cts.is_empty()
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Target;

    fn app(path: &str, include_children: bool) -> AppEntry {
        AppEntry {
            id: Uuid::new_v4(),
            exe_path: path.into(),
            display_name: "app".into(),
            include_children,
            target: Target::Direct,
            canvas: None,
        }
    }

    #[test]
    fn child_inherits_after_parent_exits_and_survives_rule_reload() {
        let tracker = ProcessTracker::new();
        let ide = app(r"C:\Apps\Antigravity.exe", true);
        let ide_id = ide.id;
        tracker.set_rules(std::slice::from_ref(&ide));

        // Launcher starts at t=100, spawns Go child at t=150, then launcher exits.
        tracker.on_process_start(1000, 100, Some(4), r"C:\Apps\Antigravity.exe");
        tracker.on_process_start(2000, 150, Some(1000), r"C:\Apps\bin\langserver.exe");
        tracker.on_process_exit(1000, 100);

        // Parent is kept as exited ancestor because child 2000 is alive.
        assert_eq!(tracker.lookup(1000), None);
        assert_eq!(tracker.lookup(2000).unwrap().matched_app, Some(ide_id));
        assert_eq!(tracker.total_records(), 2);

        // Rule change: disable include_children -> child loses inheritance!
        let mut ide_no_children = ide.clone();
        ide_no_children.include_children = false;
        tracker.set_rules(&[ide_no_children]);
        assert_eq!(tracker.lookup(2000).unwrap().matched_app, None);

        // Re-enable include_children -> child regains inheritance via preserved exited ancestor!
        tracker.set_rules(&[ide]);
        assert_eq!(tracker.lookup(2000).unwrap().matched_app, Some(ide_id));

        // When child finally exits, both records are garbage-collected.
        tracker.on_process_exit(2000, 150);
        assert_eq!(tracker.total_records(), 0);
    }

    #[test]
    fn pid_reuse_does_not_inherit_wrong_ancestor() {
        let tracker = ProcessTracker::new();
        let ide = app(r"C:\Apps\Antigravity.exe", true);
        let ide_id = ide.id;
        tracker.set_rules(&[ide]);

        // PID 500 is Antigravity at t=100, exits cleanly.
        tracker.on_process_start(500, 100, None, r"C:\Apps\Antigravity.exe");
        tracker.on_process_exit(500, 100);
        assert_eq!(tracker.total_records(), 0);

        // PID 500 is reused by Chrome at t=300; Chrome spawns helper at t=350.
        tracker.on_process_start(500, 300, None, r"C:\Apps\chrome.exe");
        tracker.on_process_start(600, 350, Some(500), r"C:\Apps\chrome_helper.exe");

        assert_eq!(tracker.lookup(500).unwrap().matched_app, None);
        assert_eq!(tracker.lookup(600).unwrap().matched_app, None);

        // Even if a process claims parent PID 500 with creation_time earlier than new PID 500 (t=200 < 300),
        // it must NOT match the newer PID 500.
        tracker.on_process_start(700, 200, Some(500), r"C:\Apps\unrelated.exe");
        assert_eq!(tracker.lookup(700).unwrap().matched_app, None);
        assert_ne!(tracker.lookup(600).unwrap().matched_app, Some(ide_id));
    }

    #[test]
    fn broker_launched_process_is_not_inherited() {
        let tracker = ProcessTracker::new();
        let ide = app(r"C:\Apps\Antigravity.exe", true);
        tracker.set_rules(&[ide]);

        tracker.on_process_start(100, 10, None, r"C:\Windows\System32\svchost.exe");
        tracker.on_process_start(200, 20, None, r"C:\Apps\Antigravity.exe");
        // App launched via COM/svchost broker has parent 100, not 200.
        tracker.on_process_start(300, 30, Some(100), r"C:\Apps\brokered.exe");

        assert_eq!(tracker.lookup(300).unwrap().matched_app, None);
    }
}
