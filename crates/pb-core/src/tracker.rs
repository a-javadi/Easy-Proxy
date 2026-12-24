//! OS-independent process ancestry tracker (Section 10.1).
//!
//! Resolves child inheritance **at process creation time** and preserves exited ancestors
//! while live descendants still reference them, so:
//! - Children stay matched even after their parent exits (launchers, shells, Electron helpers).
//! - PID reuse is handled safely via `(pid, creation_time)` keys.
//! - Config/rule reloads recompute `matched_app` & `matched_child_rule` across all live
//!   processes in creation order.
//! - A bounded per-app recent-exited child history keeps short-lived children visible in
//!   the child tree view after exit.
//! - Hot-path `lookup(pid)` is a fast map lookup with zero OS syscalls.

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::sync::RwLock;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::{clean_exe_path, normalize_exe_path, AppEntry, ChildRule, Config, Target};

const MAX_RECENT_CHILDREN_PER_APP: usize = 64;
const MAX_ANCESTOR_DEPTH: usize = 128;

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
    pub matched_child_rule: Option<Uuid>,
}

/// UI-facing aggregated child process node grouped by normalized executable under a parent app.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChildProcessNode {
    pub exe_path: String,
    pub exe_key: String,
    pub display_name: String,
    pub parent_exe_path: Option<String>,
    pub depth: u8,
    pub active_pids: Vec<u32>,
    pub is_running: bool,
    pub last_seen: DateTime<Utc>,
    pub override_rule_id: Option<Uuid>,
    pub effective_target: Target,
    pub has_global_rule: bool,
}

/// Per-parent-app child process tree group.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppChildGroup {
    pub app_id: Uuid,
    pub children: Vec<ChildProcessNode>,
}

/// Rule matching info needed by the process tracker.
#[derive(Debug, Clone)]
pub struct TrackerRuleMap {
    /// normalized exe_path -> (app_id, include_children)
    by_path: HashMap<String, (Uuid, bool)>,
    /// app_id -> normalized exe_path
    app_exe_by_id: HashMap<Uuid, String>,
    /// app_id -> include_children
    include_children: HashMap<Uuid, bool>,
    /// (app_id, normalized full child exe_path) -> child_rule_id
    child_rules_by_path: HashMap<(Uuid, String), Uuid>,
    /// (app_id, normalized basename-only child exe) -> child_rule_id
    child_rules_by_name: HashMap<(Uuid, String), Uuid>,
}

impl TrackerRuleMap {
    pub fn from_apps(apps: &[AppEntry]) -> Self {
        let mut by_path = HashMap::with_capacity(apps.len());
        let mut app_exe_by_id = HashMap::with_capacity(apps.len());
        let mut include_children = HashMap::with_capacity(apps.len());
        let mut child_rules_by_path = HashMap::new();
        let mut child_rules_by_name = HashMap::new();

        for app in apps {
            let norm = normalize_exe_path(&app.exe_path);
            by_path.insert(norm.clone(), (app.id, app.include_children));
            app_exe_by_id.insert(app.id, norm);
            include_children.insert(app.id, app.include_children);

            for rule in &app.child_rules {
                let r_norm = normalize_exe_path(&rule.exe_path);
                if is_basename_pattern(&r_norm) {
                    child_rules_by_name.insert((app.id, r_norm), rule.id);
                } else {
                    child_rules_by_path.insert((app.id, r_norm), rule.id);
                }
            }
        }

        Self {
            by_path,
            app_exe_by_id,
            include_children,
            child_rules_by_path,
            child_rules_by_name,
        }
    }

    pub fn exact_match(&self, normalized_exe: &str) -> Option<Uuid> {
        self.by_path.get(normalized_exe).map(|(id, _)| *id)
    }

    pub fn inherits_children(&self, app_id: Uuid) -> bool {
        self.include_children.get(&app_id).copied().unwrap_or(false)
    }

    pub fn match_child_rule(&self, app_id: Uuid, normalized_exe: &str) -> Option<Uuid> {
        if let Some(&rule_id) = self
            .child_rules_by_path
            .get(&(app_id, normalized_exe.to_string()))
        {
            return Some(rule_id);
        }
        let base = exe_basename(normalized_exe);
        self.child_rules_by_name
            .get(&(app_id, base.to_string()))
            .copied()
    }
}

#[derive(Debug, Clone)]
struct ProcessRecord {
    key: ProcessKey,
    parent_key: Option<ProcessKey>,
    exe_path_raw: String,
    exe_path_norm: String,
    matched_app: Option<Uuid>,
    matched_child_rule: Option<Uuid>,
    last_seen: DateTime<Utc>,
    alive: bool,
}

#[derive(Debug, Clone)]
struct RecentChild {
    exe_path_raw: String,
    parent_exe_path: Option<String>,
    depth: u8,
    last_seen: DateTime<Utc>,
    last_seq: u64,
    inherited_child_rule: Option<Uuid>,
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
    /// Bounded recent exited children per parent app_id (keyed by `exe_key`).
    recent_children: HashMap<Uuid, HashMap<String, RecentChild>>,
    /// Monotonic sequence for deterministic LRU tie-breaking within the same timestamp tick.
    next_seq: u64,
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

    /// Updates the rule table and recomputes `matched_app` / `matched_child_rule`
    /// for all tracked processes in creation-time order (ancestors before descendants).
    pub fn set_rules(&self, apps: &[AppEntry]) {
        let rule_map = TrackerRuleMap::from_apps(apps);
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.rules = Some(rule_map);
        recompute_all_locked(&mut guard);
        prune_recent_children_locked(&mut guard);
    }

    /// Records a newly started (or initially snapshotted) process.
    pub fn on_process_start(
        &self,
        pid: u32,
        creation_time: u64,
        parent_pid: Option<u32>,
        exe_path: &str,
    ) {
        let raw = clean_exe_path(exe_path);
        let norm = normalize_exe_path(exe_path);
        let key = ProcessKey { pid, creation_time };
        let now = Utc::now();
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

        let (matched_app, matched_child_rule) = compute_match_locked(&guard, &norm, parent_key);

        guard.records.insert(
            key,
            ProcessRecord {
                key,
                parent_key,
                exe_path_raw: raw,
                exe_path_norm: norm,
                matched_app,
                matched_child_rule,
                last_seen: now,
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
    /// until their descendants exit; unreferenced exited records are garbage-collected, while
    /// a bounded per-app recent-exited child history is retained for tree display.
    pub fn on_process_exit(&self, pid: u32, creation_time: u64) {
        let key = ProcessKey { pid, creation_time };
        let now = Utc::now();
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());

        if let Some(rec) = guard.records.get_mut(&key) {
            rec.alive = false;
            rec.last_seen = now.max(rec.last_seen);
        }
        if guard.live_by_pid.get(&pid) == Some(&creation_time) {
            guard.live_by_pid.remove(&pid);
        }
        guard.inaccessible_pids.remove(&pid);

        record_recent_child_locked(&mut guard, key);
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
            matched_child_rule: rec.matched_child_rule,
        })
    }

    /// Zero-allocation hot-path match lookup for a live PID.
    /// Returns `(matched_app, matched_child_rule)` without cloning `exe_path`.
    pub fn lookup_match(&self, pid: u32) -> Option<(Option<Uuid>, Option<Uuid>)> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let &creation_time = guard.live_by_pid.get(&pid)?;
        let rec = guard.records.get(&ProcessKey { pid, creation_time })?;
        Some((rec.matched_app, rec.matched_child_rule))
    }

    /// Builds a per-app snapshot of observed live and recent-exited child processes
    /// grouped by `(app_id, exe_key)`, with resolved effective targets and overrides.
    pub fn child_tree_snapshot(&self, cfg: &Config) -> Vec<AppChildGroup> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());

        let mut cfg_by_exe: HashMap<String, &AppEntry> = HashMap::with_capacity(cfg.apps.len());
        let mut cfg_by_id: HashMap<Uuid, &AppEntry> = HashMap::with_capacity(cfg.apps.len());
        for app in &cfg.apps {
            cfg_by_exe.insert(normalize_exe_path(&app.exe_path), app);
            cfg_by_id.insert(app.id, app);
        }

        let mut live_by_app: HashMap<Uuid, HashMap<String, LiveChildAgg>> = HashMap::new();
        for rec in guard.records.values() {
            if !rec.alive {
                continue;
            }
            let Some((app_id, depth, parent_exe_path)) =
                resolve_tree_ancestor_with_map(&guard, rec, |norm| {
                    cfg_by_exe.get(norm).map(|a| a.id)
                })
            else {
                continue;
            };
            let Some(app) = cfg_by_id.get(&app_id).copied() else {
                continue;
            };
            if rec.exe_path_norm == normalize_exe_path(&app.exe_path) {
                continue;
            }

            let by_exe = live_by_app.entry(app_id).or_default();
            by_exe
                .entry(rec.exe_path_norm.clone())
                .and_modify(|agg| agg.merge(rec, depth, &parent_exe_path))
                .or_insert_with(|| LiveChildAgg::new(rec, depth, parent_exe_path));
        }

        let mut groups = Vec::new();
        for app in &cfg.apps {
            let app_own_exe = normalize_exe_path(&app.exe_path);
            let live_map = live_by_app.get(&app.id);
            let recent_map = guard.recent_children.get(&app.id);

            let mut keys: HashSet<String> = HashSet::new();
            if let Some(m) = live_map {
                keys.extend(m.keys().cloned());
            }
            if let Some(m) = recent_map {
                keys.extend(m.keys().cloned());
            }

            let mut children = Vec::with_capacity(keys.len());
            for exe_key in keys {
                if exe_key == app_own_exe {
                    continue;
                }
                let live = live_map.and_then(|m| m.get(&exe_key));
                let recent = recent_map.and_then(|m| m.get(&exe_key));
                let node = build_child_node(app, cfg, &cfg_by_exe, &exe_key, live, recent);
                children.push(node);
            }

            if children.is_empty() {
                continue;
            }
            children.sort_by(|a, b| {
                (!a.is_running, a.depth, Reverse(a.last_seen), &a.exe_key).cmp(&(
                    !b.is_running,
                    b.depth,
                    Reverse(b.last_seen),
                    &b.exe_key,
                ))
            });
            groups.push(AppChildGroup {
                app_id: app.id,
                children,
            });
        }

        groups
    }

    /// Returns every live process PID that descends from any PID in `root_pids`,
    /// mapped to the nearest matching root ancestor PID.
    ///
    /// Used by the service Loop Guard so helper subprocesses spawned by a local
    /// proxy listener (e.g. a GUI core spawning `sing-box.exe` / `xray.exe`) inherit
    /// the same bypass/adapter protection and never loop back through Easy-Proxy.
    pub fn descendants_of(&self, root_pids: &HashSet<u32>) -> HashMap<u32, u32> {
        let mut out = HashMap::new();
        if root_pids.is_empty() {
            return out;
        }
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        for (&pid, &ct) in &guard.live_by_pid {
            if root_pids.contains(&pid) {
                continue;
            }
            let Some(rec) = guard.records.get(&ProcessKey {
                pid,
                creation_time: ct,
            }) else {
                continue;
            };
            let mut cur_parent = rec.parent_key;
            let mut depth = 0usize;
            while let Some(pkey) = cur_parent {
                if depth >= MAX_ANCESTOR_DEPTH {
                    break;
                }
                if root_pids.contains(&pkey.pid) {
                    out.insert(pid, pkey.pid);
                    break;
                }
                cur_parent = guard.records.get(&pkey).and_then(|p| p.parent_key);
                depth += 1;
            }
        }
        out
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

struct LiveChildAgg {
    active_pids: Vec<u32>,
    rep_depth: u8,
    rep_pid: u32,
    rep_exe_path: String,
    rep_parent_exe_path: Option<String>,
    rep_matched_child_rule: Option<Uuid>,
    rep_last_seen: DateTime<Utc>,
    max_last_seen: DateTime<Utc>,
}

impl LiveChildAgg {
    fn new(rec: &ProcessRecord, depth: u8, parent_exe_path: Option<String>) -> Self {
        Self {
            active_pids: vec![rec.key.pid],
            rep_depth: depth,
            rep_pid: rec.key.pid,
            rep_exe_path: rec.exe_path_raw.clone(),
            rep_parent_exe_path: parent_exe_path,
            rep_matched_child_rule: rec.matched_child_rule,
            rep_last_seen: rec.last_seen,
            max_last_seen: rec.last_seen,
        }
    }

    fn merge(&mut self, rec: &ProcessRecord, depth: u8, parent_exe_path: &Option<String>) {
        self.active_pids.push(rec.key.pid);
        if rec.last_seen > self.max_last_seen {
            self.max_last_seen = rec.last_seen;
        }
        let incoming_rank = (depth, Reverse(rec.last_seen), rec.key.pid);
        let current_rank = (self.rep_depth, Reverse(self.rep_last_seen), self.rep_pid);
        if incoming_rank < current_rank {
            self.rep_depth = depth;
            self.rep_pid = rec.key.pid;
            self.rep_exe_path = rec.exe_path_raw.clone();
            self.rep_parent_exe_path = parent_exe_path.clone();
            self.rep_matched_child_rule = rec.matched_child_rule;
            self.rep_last_seen = rec.last_seen;
        }
    }
}

fn build_child_node(
    app: &AppEntry,
    cfg: &Config,
    cfg_by_exe: &HashMap<String, &AppEntry>,
    exe_key: &str,
    live: Option<&LiveChildAgg>,
    recent: Option<&RecentChild>,
) -> ChildProcessNode {
    let (
        exe_path,
        parent_exe_path,
        depth,
        mut active_pids,
        is_running,
        last_seen,
        inherited_rule_id,
    ) = match (live, recent) {
        (Some(l), r) => (
            l.rep_exe_path.clone(),
            l.rep_parent_exe_path.clone(),
            l.rep_depth,
            l.active_pids.clone(),
            true,
            r.map_or(l.max_last_seen, |rec| l.max_last_seen.max(rec.last_seen)),
            l.rep_matched_child_rule,
        ),
        (None, Some(r)) => (
            r.exe_path_raw.clone(),
            r.parent_exe_path.clone(),
            r.depth,
            Vec::new(),
            false,
            r.last_seen,
            r.inherited_child_rule,
        ),
        (None, None) => unreachable!("child key must come from live or recent"),
    };
    active_pids.sort_unstable();

    let global_app = cfg_by_exe.get(exe_key).copied();
    let has_global_rule = global_app.is_some();
    let direct_rule = find_matching_child_rule(&app.child_rules, exe_key);
    let override_rule_id = direct_rule.map(|r| r.id);

    let effective_target = if let Some(ga) = global_app {
        ga.target.clone()
    } else if !app.include_children {
        cfg.settings.default_target.clone()
    } else if let Some(dr) = direct_rule {
        dr.target.clone()
    } else if let Some(ir) =
        inherited_rule_id.and_then(|rid| app.child_rules.iter().find(|r| r.id == rid))
    {
        ir.target.clone()
    } else {
        app.target.clone()
    };

    let display_name = direct_rule
        .map(|r| r.display_name.trim())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            global_app
                .map(|a| a.display_name.trim())
                .filter(|s| !s.is_empty())
        })
        .map(ToString::to_string)
        .unwrap_or_else(|| exe_display_name_fallback(&exe_path));

    ChildProcessNode {
        exe_path,
        exe_key: exe_key.to_string(),
        display_name,
        parent_exe_path,
        depth,
        active_pids,
        is_running,
        last_seen,
        override_rule_id,
        effective_target,
        has_global_rule,
    }
}

fn is_basename_pattern(norm_exe: &str) -> bool {
    !norm_exe.contains('\\') && !norm_exe.contains(':')
}

fn exe_basename(norm_exe: &str) -> &str {
    norm_exe.rsplit('\\').next().unwrap_or(norm_exe)
}

fn exe_display_name_fallback(exe_path: &str) -> String {
    let norm = exe_path.replace('/', "\\");
    let file = norm.rsplit('\\').next().unwrap_or(&norm);
    match file.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && ext.eq_ignore_ascii_case("exe") => {
            stem.to_string()
        }
        _ => file.to_string(),
    }
}

fn find_matching_child_rule<'a>(
    child_rules: &'a [ChildRule],
    norm_exe: &str,
) -> Option<&'a ChildRule> {
    if let Some(rule) = child_rules
        .iter()
        .find(|r| normalize_exe_path(&r.exe_path) == norm_exe)
    {
        return Some(rule);
    }
    let base = exe_basename(norm_exe);
    child_rules.iter().find(|r| {
        let r_norm = normalize_exe_path(&r.exe_path);
        is_basename_pattern(&r_norm) && r_norm == base
    })
}

fn compute_match_locked(
    guard: &Inner,
    exe_path_norm: &str,
    parent_key: Option<ProcessKey>,
) -> (Option<Uuid>, Option<Uuid>) {
    let Some(rules) = guard.rules.as_ref() else {
        return (None, None);
    };
    // 1. Exact top-level AppEntry path match ALWAYS wins (`matched_child_rule = None`).
    if let Some(app_id) = rules.exact_match(exe_path_norm) {
        return (Some(app_id), None);
    }
    // 2. Otherwise inherit parent's matched_app if that app enables `include_children`.
    let Some(pkey) = parent_key else {
        return (None, None);
    };
    let Some(parent) = guard.records.get(&pkey) else {
        return (None, None);
    };
    let Some(parent_app) = parent.matched_app else {
        return (None, None);
    };
    if !rules.inherits_children(parent_app) {
        return (None, None);
    }
    if let Some(rule_id) = rules.match_child_rule(parent_app, exe_path_norm) {
        return (Some(parent_app), Some(rule_id));
    }
    (Some(parent_app), parent.matched_child_rule)
}

fn resolve_tree_ancestor_with_map<F>(
    guard: &Inner,
    rec: &ProcessRecord,
    exact_lookup: F,
) -> Option<(Uuid, u8, Option<String>)>
where
    F: Fn(&str) -> Option<Uuid>,
{
    let immediate_parent_exe = rec
        .parent_key
        .and_then(|pk| guard.records.get(&pk))
        .map(|p| p.exe_path_raw.clone());

    let mut cur = rec.parent_key;
    let mut depth: u8 = 1;
    let mut steps = 0usize;

    while let Some(pkey) = cur {
        let anc = guard.records.get(&pkey)?;
        if let Some(app_id) = exact_lookup(&anc.exe_path_norm) {
            if rec.exe_path_norm == anc.exe_path_norm {
                return None;
            }
            return Some((app_id, depth, immediate_parent_exe));
        }
        cur = anc.parent_key;
        depth = depth.saturating_add(1);
        steps += 1;
        if steps >= MAX_ANCESTOR_DEPTH {
            break;
        }
    }
    None
}

fn record_recent_child_locked(guard: &mut Inner, key: ProcessKey) {
    let Some(rules) = guard.rules.as_ref() else {
        return;
    };
    let Some(rec) = guard.records.get(&key).cloned() else {
        return;
    };
    let Some((app_id, depth, parent_exe_path)) =
        resolve_tree_ancestor_with_map(guard, &rec, |norm| rules.exact_match(norm))
    else {
        return;
    };
    if rules
        .app_exe_by_id
        .get(&app_id)
        .is_some_and(|own| own == &rec.exe_path_norm)
    {
        return;
    }

    guard.next_seq = guard.next_seq.wrapping_add(1);
    let seq = guard.next_seq;
    let per_app = guard.recent_children.entry(app_id).or_default();

    if let Some(existing) = per_app.get_mut(&rec.exe_path_norm) {
        existing.last_seen = rec.last_seen.max(existing.last_seen);
        existing.last_seq = seq;
        if depth <= existing.depth {
            existing.depth = depth;
            existing.parent_exe_path = parent_exe_path;
            existing.exe_path_raw = rec.exe_path_raw;
            existing.inherited_child_rule = rec.matched_child_rule;
        }
        return;
    }

    if per_app.len() >= MAX_RECENT_CHILDREN_PER_APP {
        if let Some(evict_key) = per_app
            .iter()
            .min_by_key(|(k, v)| (v.last_seen, v.last_seq, (*k).clone()))
            .map(|(k, _)| k.clone())
        {
            per_app.remove(&evict_key);
        }
    }

    per_app.insert(
        rec.exe_path_norm,
        RecentChild {
            exe_path_raw: rec.exe_path_raw,
            parent_exe_path,
            depth,
            last_seen: rec.last_seen,
            last_seq: seq,
            inherited_child_rule: rec.matched_child_rule,
        },
    );
}

fn prune_recent_children_locked(guard: &mut Inner) {
    let Some(rules) = guard.rules.as_ref() else {
        guard.recent_children.clear();
        return;
    };
    guard.recent_children.retain(|app_id, per_app| {
        let Some(own_exe) = rules.app_exe_by_id.get(app_id) else {
            return false;
        };
        per_app.remove(own_exe);
        !per_app.is_empty()
    });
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
        let (matched_app, matched_child_rule) = compute_match_locked(guard, &exe_norm, parent_key);
        if let Some(rec) = guard.records.get_mut(&key) {
            rec.matched_app = matched_app;
            rec.matched_child_rule = matched_child_rule;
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
    use crate::config::{Config, Proxy, ProxyKind, Target};

    fn app(path: &str, include_children: bool) -> AppEntry {
        AppEntry {
            id: Uuid::new_v4(),
            exe_path: path.into(),
            display_name: "app".into(),
            include_children,
            target: Target::Direct,
            canvas: None,
            child_rules: Vec::new(),
            dns_server_id: None,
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

    #[test]
    fn multi_level_child_tree_groups_merges_pids_and_preserves_casing() {
        let proxy_id = Uuid::new_v4();
        let mut codex = app(r"C:\Apps\Codex\Codex.exe", true);
        codex.display_name = "Codex".into();
        codex.target = Target::Proxy(proxy_id);

        let mut cfg = Config::default();
        cfg.proxies.push(Proxy {
            id: proxy_id,
            name: "p1".into(),
            kind: ProxyKind::Socks5,
            host: "127.0.0.1".into(),
            port: 10808,
            username: None,
            credential_key: None,
            adapter_id: None,
            upstream_proxy_id: None,
            dns_server_id: None,
        });
        cfg.apps.push(codex.clone());

        let tracker = ProcessTracker::new();
        tracker.set_rules(&cfg.apps);

        // Root Codex + self-spawned helper Codex (must NOT appear as a child of itself!)
        tracker.on_process_start(100, 10, None, r"\\?\C:/Apps/Codex/Codex.exe");
        tracker.on_process_start(101, 15, Some(100), r"C:\Apps\Codex\Codex.exe");
        // Depth 1: cmd.exe; Depth 2: two python.exe PIDs; Depth 1: another python.exe directly under Codex
        tracker.on_process_start(200, 20, Some(100), r"C:\Windows\System32\cmd.exe");
        tracker.on_process_start(300, 30, Some(200), r"C:\Python312\Python.exe");
        tracker.on_process_start(301, 35, Some(100), r"C:\Python312\Python.exe");
        tracker.on_process_start(400, 40, Some(300), r"C:\Python312\Scripts\pip.exe");

        let groups = tracker.child_tree_snapshot(&cfg);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].app_id, codex.id);
        let children = &groups[0].children;
        // Codex.exe itself is excluded -> cmd.exe, Python.exe, pip.exe
        assert_eq!(children.len(), 3);
        assert!(!children.iter().any(|c| c.exe_key.ends_with("codex.exe")));

        let py = children
            .iter()
            .find(|c| c.exe_key == r"c:\python312\python.exe")
            .unwrap();
        assert_eq!(py.exe_path, r"C:\Python312\Python.exe");
        assert_eq!(py.display_name, "Python");
        assert_eq!(py.active_pids, vec![300, 301]);
        assert!(py.is_running);
        // Representative shallowest depth (PID 301 under Codex.exe at depth 1)
        assert_eq!(py.depth, 1);
        assert_eq!(
            py.parent_exe_path.as_deref(),
            Some(r"C:\Apps\Codex\Codex.exe")
        );
        assert_eq!(py.effective_target, Target::Proxy(proxy_id));
        assert!(!py.has_global_rule);

        let pip = children
            .iter()
            .find(|c| c.exe_key == r"c:\python312\scripts\pip.exe")
            .unwrap();
        assert_eq!(pip.depth, 3);
        assert_eq!(
            pip.parent_exe_path.as_deref(),
            Some(r"C:\Python312\Python.exe")
        );
    }

    #[test]
    fn exited_recent_child_history_survives_exit_and_is_bounded_to_64() {
        let mut codex = app(r"C:\Apps\Codex.exe", true);
        codex.target = Target::Direct;
        let mut cfg = Config::default();
        cfg.apps.push(codex.clone());

        let tracker = ProcessTracker::new();
        tracker.set_rules(&cfg.apps);

        tracker.on_process_start(100, 10, None, r"C:\Apps\Codex.exe");
        for i in 0..70u32 {
            let pid = 1000 + i;
            let ct = 100 + u64::from(i);
            let path = format!(r"C:\Tools\Child_{i:02}.exe");
            tracker.on_process_start(pid, ct, Some(100), &path);
            tracker.on_process_exit(pid, ct);
        }

        let groups = tracker.child_tree_snapshot(&cfg);
        assert_eq!(groups.len(), 1);
        let children = &groups[0].children;
        assert_eq!(children.len(), MAX_RECENT_CHILDREN_PER_APP);
        // Oldest 6 (Child_00..Child_05) evicted; newest 64 remain as non-running recent entries.
        assert!(!children
            .iter()
            .any(|c| c.exe_key == r"c:\tools\child_00.exe"));
        assert!(!children
            .iter()
            .any(|c| c.exe_key == r"c:\tools\child_05.exe"));
        let newest = children
            .iter()
            .find(|c| c.exe_key == r"c:\tools\child_69.exe")
            .unwrap();
        assert!(!newest.is_running);
        assert!(newest.active_pids.is_empty());
        assert_eq!(newest.exe_path, r"C:\Tools\Child_69.exe");
        assert_eq!(newest.depth, 1);
    }

    #[test]
    fn child_rule_override_grandchild_inheritance_and_top_level_precedence() {
        let p_codex = Uuid::new_v4();
        let p_global = Uuid::new_v4();
        let py_rule_id = Uuid::new_v4();
        let ssh_rule_id = Uuid::new_v4();

        let mut codex = app(r"C:\Apps\Codex.exe", true);
        codex.target = Target::Proxy(p_codex);
        codex.child_rules = vec![
            ChildRule {
                id: py_rule_id,
                exe_path: r"C:\Python312\python.exe".into(),
                display_name: "Python Direct".into(),
                target: Target::Direct,
            },
            ChildRule {
                id: ssh_rule_id,
                exe_path: "ssh.exe".into(), // basename-only child rule
                display_name: "SSH Block".into(),
                target: Target::Block,
            },
        ];

        let mut git_global = app(r"C:\Program Files\Git\cmd\git.exe", true);
        git_global.display_name = "Git Global".into();
        git_global.target = Target::Proxy(p_global);

        let mut cfg = Config::default();
        cfg.proxies.push(Proxy {
            id: p_codex,
            name: "p_codex".into(),
            kind: ProxyKind::Socks5,
            host: "127.0.0.1".into(),
            port: 10808,
            username: None,
            credential_key: None,
            adapter_id: None,
            upstream_proxy_id: None,
            dns_server_id: None,
        });
        cfg.proxies.push(Proxy {
            id: p_global,
            name: "p_global".into(),
            kind: ProxyKind::Socks5,
            host: "127.0.0.1".into(),
            port: 10809,
            username: None,
            credential_key: None,
            adapter_id: None,
            upstream_proxy_id: None,
            dns_server_id: None,
        });
        cfg.apps.push(codex.clone());
        cfg.apps.push(git_global.clone());

        let tracker = ProcessTracker::new();
        tracker.set_rules(&cfg.apps);

        tracker.on_process_start(100, 10, None, r"C:\Apps\Codex.exe");
        tracker.on_process_start(200, 20, Some(100), r"C:\Python312\python.exe");
        // Grandchild under overridden python.exe inherits (codex.id, Some(py_rule_id))
        tracker.on_process_start(201, 30, Some(200), r"C:\Python312\Scripts\pip.exe");
        // Basename rule matches ssh.exe spawned by Codex
        tracker.on_process_start(202, 40, Some(100), r"C:\Windows\System32\OpenSSH\ssh.exe");
        // Top-level AppEntry git.exe spawned by Codex ALWAYS matches top-level git_global
        tracker.on_process_start(300, 50, Some(100), r"C:\Program Files\Git\cmd\git.exe");
        // Child of git.exe inherits from git_global, NOT Codex
        tracker.on_process_start(301, 60, Some(300), r"C:\Program Files\Git\usr\bin\curl.exe");

        let py_proc = tracker.lookup(200).unwrap();
        assert_eq!(py_proc.matched_app, Some(codex.id));
        assert_eq!(py_proc.matched_child_rule, Some(py_rule_id));

        let pip_proc = tracker.lookup(201).unwrap();
        assert_eq!(pip_proc.matched_app, Some(codex.id));
        assert_eq!(pip_proc.matched_child_rule, Some(py_rule_id));

        let ssh_proc = tracker.lookup(202).unwrap();
        assert_eq!(ssh_proc.matched_app, Some(codex.id));
        assert_eq!(ssh_proc.matched_child_rule, Some(ssh_rule_id));

        let git_proc = tracker.lookup(300).unwrap();
        assert_eq!(git_proc.matched_app, Some(git_global.id));
        assert_eq!(git_proc.matched_child_rule, None);

        let curl_proc = tracker.lookup(301).unwrap();
        assert_eq!(curl_proc.matched_app, Some(git_global.id));
        assert_eq!(curl_proc.matched_child_rule, None);

        // Verify snapshot metadata
        let groups = tracker.child_tree_snapshot(&cfg);
        let codex_group = groups.iter().find(|g| g.app_id == codex.id).unwrap();

        let py_node = codex_group
            .children
            .iter()
            .find(|c| c.exe_key == r"c:\python312\python.exe")
            .unwrap();
        assert_eq!(py_node.override_rule_id, Some(py_rule_id));
        assert_eq!(py_node.effective_target, Target::Direct);
        assert_eq!(py_node.display_name, "Python Direct");
        assert!(!py_node.has_global_rule);

        let pip_node = codex_group
            .children
            .iter()
            .find(|c| c.exe_key == r"c:\python312\scripts\pip.exe")
            .unwrap();
        assert_eq!(pip_node.override_rule_id, None);
        assert_eq!(pip_node.effective_target, Target::Direct);

        let git_node = codex_group
            .children
            .iter()
            .find(|c| c.exe_key == r"c:\program files\git\cmd\git.exe")
            .unwrap();
        assert!(git_node.has_global_rule);
        assert_eq!(git_node.effective_target, Target::Proxy(p_global));
        assert_eq!(git_node.override_rule_id, None);

        // When include_children is turned off, non-global children fall back to default_target
        // while still remaining visible in the tree so the UI can warn the user.
        cfg.settings.default_target = Target::Block;
        cfg.apps[0].include_children = false;
        tracker.set_rules(&cfg.apps);
        assert_eq!(tracker.lookup(200).unwrap().matched_app, None);
        assert_eq!(tracker.lookup(201).unwrap().matched_app, None);
        assert_eq!(
            tracker.lookup(300).unwrap().matched_app,
            Some(git_global.id)
        );

        let groups_off = tracker.child_tree_snapshot(&cfg);
        let codex_group_off = groups_off.iter().find(|g| g.app_id == codex.id).unwrap();
        let py_node_off = codex_group_off
            .children
            .iter()
            .find(|c| c.exe_key == r"c:\python312\python.exe")
            .unwrap();
        assert_eq!(py_node_off.override_rule_id, Some(py_rule_id));
        assert_eq!(py_node_off.effective_target, Target::Block);
        let git_node_off = codex_group_off
            .children
            .iter()
            .find(|c| c.exe_key == r"c:\program files\git\cmd\git.exe")
            .unwrap();
        assert_eq!(git_node_off.effective_target, Target::Proxy(p_global));
    }

    #[test]
    fn exe_display_name_fallback_handles_non_ascii_safely() {
        assert_eq!(exe_display_name_fallback(r"C:\Apps\Python.EXE"), "Python");
        assert_eq!(exe_display_name_fallback("برنامه.sh"), "برنامه.sh");
        assert_eq!(exe_display_name_fallback("x🎉y"), "x🎉y");
        assert_eq!(exe_display_name_fallback(r"C:\Apps\برنامه.exe"), "برنامه");
        assert_eq!(exe_display_name_fallback(".exe"), ".exe");
    }

    #[test]
    fn lookup_match_matches_lookup_across_exact_child_and_unmatched() {
        let tracker = ProcessTracker::new();
        let mut parent = app(r"C:\Apps\Ide.exe", true);
        let child_rule_id = Uuid::new_v4();
        parent.child_rules.push(ChildRule {
            id: child_rule_id,
            exe_path: "python.exe".into(),
            display_name: "Python".into(),
            target: Target::Direct,
        });
        tracker.set_rules(std::slice::from_ref(&parent));

        tracker.on_process_start(100, 10, None, r"C:\Apps\Ide.exe");
        tracker.on_process_start(101, 20, Some(100), r"C:\Python312\python.exe");
        tracker.on_process_start(102, 30, None, r"C:\Windows\System32\svchost.exe");

        for pid in [100, 101, 102, 999] {
            let expected = tracker
                .lookup(pid)
                .map(|p| (p.matched_app, p.matched_child_rule));
            assert_eq!(tracker.lookup_match(pid), expected);
        }
        assert_eq!(tracker.lookup_match(100), Some((Some(parent.id), None)));
        assert_eq!(
            tracker.lookup_match(101),
            Some((Some(parent.id), Some(child_rule_id)))
        );
        assert_eq!(tracker.lookup_match(102), Some((None, None)));
        assert_eq!(tracker.lookup_match(999), None);

        tracker.on_process_exit(102, 30);
        assert_eq!(tracker.lookup_match(102), None);
    }

    #[test]
    fn descendants_of_finds_live_children_and_grandchildren() {
        let tracker = ProcessTracker::new();
        tracker.on_process_start(10, 1, None, r"C:\Apps\hiddify.exe");
        tracker.on_process_start(11, 2, Some(10), r"C:\Apps\sing-box.exe");
        tracker.on_process_start(12, 3, Some(11), r"C:\Apps\dns-helper.exe");
        tracker.on_process_start(20, 4, None, r"C:\Apps\chrome.exe");

        // Exit middle process (11); grandchild (12) still traces back to root (10).
        tracker.on_process_exit(11, 2);

        let roots: HashSet<u32> = [10].into_iter().collect();
        let desc = tracker.descendants_of(&roots);
        assert_eq!(desc.get(&12), Some(&10));
        assert!(!desc.contains_key(&10));
        assert!(!desc.contains_key(&11));
        assert!(!desc.contains_key(&20));
    }
}
