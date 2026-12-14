//! Strictly in-memory credential store for the privileged service (Section 6.2 & 13.3).
//!
//! Passwords are synced only in memory from IPC requests, NEVER written to disk,
//! NEVER logged, and zeroized on overwrite, removal, or drop.

use std::collections::{HashMap, HashSet};
use std::fmt;

use dashmap::DashMap;
use pb_relay::CredentialStore;
use zeroize::{Zeroize, Zeroizing};

/// In-memory `CredentialStore` backing `pb_relay::Engine` inside the service process.
#[derive(Default)]
pub struct ServiceCredentials {
    map: DashMap<String, Zeroizing<String>>,
}

impl ServiceCredentials {
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces the credential map from a full IPC snapshot.
    ///
    /// Keys absent from `creds` are removed (zeroizing their buffers), and overwritten
    /// passwords have their previous `Zeroizing<String>` scrubbed immediately on drop.
    pub fn sync_from_map(&self, mut creds: HashMap<String, String>) {
        let keep: HashSet<String> = creds.keys().cloned().collect();
        self.map.retain(|k, _| keep.contains(k));
        for (k, v) in creds.drain() {
            self.map.insert(k, Zeroizing::new(v));
        }
    }

    /// Inserts or updates credentials from a partial IPC map without removing unrelated keys.
    pub fn upsert_from_map(&self, mut creds: HashMap<String, String>) {
        for (k, v) in creds.drain() {
            self.map.insert(k, Zeroizing::new(v));
        }
    }

    /// Sets or replaces a single credential key in memory (previous value is zeroized).
    pub fn set_password(&self, key: impl Into<String>, password: impl Into<String>) {
        self.map.insert(key.into(), Zeroizing::new(password.into()));
    }

    /// Removes and zeroizes a single credential key if present.
    pub fn remove_password(&self, key: &str) -> bool {
        self.map.remove(key).is_some()
    }

    /// Clears and zeroizes all stored passwords.
    pub fn clear(&self) {
        self.map.clear();
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

impl CredentialStore for ServiceCredentials {
    fn get_password(&self, key: &str) -> Option<String> {
        self.map
            .get(key)
            .map(|entry| entry.value().as_str().to_owned())
    }
}

impl fmt::Debug for ServiceCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceCredentials")
            .field("count", &self.map.len())
            .finish()
    }
}

impl Drop for ServiceCredentials {
    fn drop(&mut self) {
        self.map.clear();
    }
}

/// Scrubs and clears a transient secret `String` in memory.
pub fn scrub_string(secret: &mut String) {
    secret.zeroize();
}

/// Scrubs and clears every secret value in a transient `HashMap`.
pub fn scrub_credentials_map(creds: &mut HashMap<String, String>) {
    for val in creds.values_mut() {
        val.zeroize();
    }
    creds.clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_upsert_remove_clear_and_redact_debug() {
        let store = ServiceCredentials::new();
        assert!(store.is_empty());

        let mut initial = HashMap::new();
        initial.insert("proxy:1".into(), "secret-alpha".into());
        initial.insert("proxy:2".into(), "secret-beta".into());
        store.sync_from_map(initial);

        assert_eq!(store.len(), 2);
        assert_eq!(
            store.get_password("proxy:1").as_deref(),
            Some("secret-alpha")
        );
        assert_eq!(
            store.get_password("proxy:2").as_deref(),
            Some("secret-beta")
        );

        // Debug output must never leak keys or passwords.
        let dbg = format!("{store:?}");
        assert!(!dbg.contains("secret-alpha"));
        assert!(!dbg.contains("secret-beta"));
        assert!(!dbg.contains("proxy:1"));

        // Overwrite proxy:1 and remove proxy:2 via sync_from_map.
        let mut next = HashMap::new();
        next.insert("proxy:1".into(), "secret-gamma".into());
        next.insert("proxy:3".into(), "secret-delta".into());
        store.sync_from_map(next);

        assert_eq!(store.len(), 2);
        assert_eq!(
            store.get_password("proxy:1").as_deref(),
            Some("secret-gamma")
        );
        assert_eq!(store.get_password("proxy:2"), None);
        assert_eq!(
            store.get_password("proxy:3").as_deref(),
            Some("secret-delta")
        );

        // Upsert keeps existing unrelated keys intact.
        let mut partial = HashMap::new();
        partial.insert("proxy:3".into(), "secret-epsilon".into());
        store.upsert_from_map(partial);
        assert_eq!(
            store.get_password("proxy:1").as_deref(),
            Some("secret-gamma")
        );
        assert_eq!(
            store.get_password("proxy:3").as_deref(),
            Some("secret-epsilon")
        );

        assert!(store.remove_password("proxy:1"));
        assert!(!store.remove_password("proxy:1"));
        assert_eq!(store.get_password("proxy:1"), None);

        store.clear();
        assert!(store.is_empty());
        assert_eq!(store.get_password("proxy:3"), None);
    }

    #[test]
    fn scrub_helpers_clear_buffers() {
        let mut pw = String::from("hunter2");
        scrub_string(&mut pw);
        assert!(pw.is_empty());

        let mut map = HashMap::new();
        map.insert("k".into(), "very-secret".into());
        scrub_credentials_map(&mut map);
        assert!(map.is_empty());
    }
}
