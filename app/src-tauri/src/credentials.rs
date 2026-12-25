//! OS credential storage backed by Windows Credential Manager (`keyring`).
//!
//! Passwords are NEVER written to `config.json` and NEVER logged.

use pb_relay::CredentialStore;
use tracing::warn;
use uuid::Uuid;

const SERVICE_NAME: &str = "Easy-Proxy";
const LEGACY_SERVICE_NAME: &str = "AppRoute";

/// Generates the stable Credential Manager key for a proxy entry.
pub fn credential_key_for_proxy(proxy_id: Uuid) -> String {
    format!("proxy:{proxy_id}")
}

/// Stable Credential Manager key for the Windows Mobile Hotspot WPA2 passphrase.
pub fn credential_key_for_hotspot() -> String {
    "hotspot:passphrase".to_string()
}

/// Credential store backed by Windows Credential Manager (via `keyring`).
#[derive(Default)]
pub struct KeyringCredentials;

impl KeyringCredentials {
    pub fn set_password(&self, key: &str, password: &str) -> anyhow::Result<()> {
        let entry = keyring::Entry::new(SERVICE_NAME, key)?;
        entry.set_password(password)?;
        Ok(())
    }

    pub fn delete_password(&self, key: &str) {
        for service in [SERVICE_NAME, LEGACY_SERVICE_NAME] {
            match keyring::Entry::new(service, key) {
                Ok(entry) => {
                    if let Err(err) = entry.delete_credential() {
                        // Ignore "not found" errors when deleting optional credentials.
                        if !matches!(err, keyring::Error::NoEntry) {
                            warn!(
                                key,
                                service, "failed to delete credential from OS store: {err}"
                            );
                        }
                    }
                }
                Err(err) => {
                    warn!(
                        key,
                        service, "failed to open keyring entry for deletion: {err}"
                    );
                }
            }
        }
    }
}

impl CredentialStore for KeyringCredentials {
    fn get_password(&self, key: &str) -> Option<String> {
        for service in [SERVICE_NAME, LEGACY_SERVICE_NAME] {
            let Ok(entry) = keyring::Entry::new(service, key) else {
                continue;
            };
            match entry.get_password() {
                Ok(pw) => return Some(pw),
                Err(keyring::Error::NoEntry) => continue,
                Err(err) => {
                    warn!(
                        key,
                        service, "failed to read credential from OS store: {err}"
                    );
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_key_is_stable_and_contains_no_secret() {
        let id = Uuid::nil();
        let key = credential_key_for_proxy(id);
        assert_eq!(key, "proxy:00000000-0000-0000-0000-000000000000");
    }

    #[cfg(windows)]
    #[test]
    fn windows_credential_manager_roundtrip() {
        let store = KeyringCredentials;
        let test_key = format!("easy-proxy-test-{}", Uuid::new_v4());
        store
            .set_password(&test_key, "s3cr3t!pass#test")
            .expect("store password in Windows Credential Manager");
        let fetched = store.get_password(&test_key);
        store.delete_password(&test_key);
        assert_eq!(fetched.as_deref(), Some("s3cr3t!pass#test"));
        assert_eq!(store.get_password(&test_key), None);
    }
}
