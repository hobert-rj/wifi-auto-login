//! Network discovery composed from the platform adapter plus saved profiles.

use crate::config::AppConfig;
use crate::platform;
use std::collections::BTreeSet;

/// Every SSID the UI should offer: visible, saved in the OS, currently
/// connected, and already configured in this application.
pub fn scan_all_ssids() -> Vec<String> {
    let mut ssids = BTreeSet::new();

    ssids.extend(platform::scan_visible_ssids());
    ssids.extend(platform::scan_saved_ssids());

    if let Some(current) = platform::get_current_ssid() {
        ssids.insert(current);
    }

    let config = AppConfig::load();
    if let Ok(config) = config {
        for profile in config.profiles.values() {
            ssids.insert(profile.ssid.clone());
        }
    }

    ssids.into_iter().collect()
}
