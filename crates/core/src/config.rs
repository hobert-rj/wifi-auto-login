//! Wi-Fi credential profiles and the INI-backed application configuration.
//!
//! The file format is INI-compatible but sections for new profiles are stored
//! as `[profile.<base64 of the lower-case SSID>]` with an explicit `SSID=` key.
//! That avoids breaking the file when an SSID contains `]`, `=` or spaces.
//! Legacy `[ssid]` sections and legacy top-level values are still read and are
//! rewritten in the new format on the next save.

use crate::platform;
use crate::portal::validate_portal;
use crate::util::{base64_decode, base64_encode};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

pub const DEFAULT_INTERVAL_SEC: u64 = 15;
pub const MIN_INTERVAL_SEC: u64 = 5;
pub const MAX_INTERVAL_SEC: u64 = 3600;

const MAX_PROFILES: usize = 64;
const MAX_CONFIG_BYTES: u64 = 256 * 1024;
const MAX_SSID_CHARS: usize = 128;
const MAX_USERNAME_CHARS: usize = 256;
const MAX_PASSWORD_CHARS: usize = 1024;
const MAX_PORTAL_CHARS: usize = 512;
const MAX_SECTION_CHARS: usize = 512;
const NEW_SECTION_PREFIX: &str = "profile.";

#[derive(Clone)]
pub struct WifiProfile {
    pub ssid: String,
    pub username: String,
    pub password: String,
    pub portal_host: String,
    pub enabled: bool,
}

impl Default for WifiProfile {
    fn default() -> Self {
        Self {
            ssid: String::new(),
            username: String::new(),
            password: String::new(),
            portal_host: String::new(),
            enabled: true,
        }
    }
}

impl fmt::Debug for WifiProfile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WifiProfile")
            .field("ssid", &self.ssid)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("portal_host", &self.portal_host)
            .field("enabled", &self.enabled)
            .finish()
    }
}

#[derive(Clone)]
pub struct AppConfig {
    pub interval_sec: u64,
    pub profiles: BTreeMap<String, WifiProfile>,
    /// Non-fatal problems from the last load (skipped profiles, bad values).
    pub warnings: Vec<String>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            interval_sec: DEFAULT_INTERVAL_SEC,
            profiles: BTreeMap::new(),
            warnings: Vec::new(),
        }
    }
}

impl fmt::Debug for AppConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AppConfig")
            .field("interval_sec", &self.interval_sec)
            .field("profiles", &self.profiles)
            .field("warnings", &self.warnings)
            .finish()
    }
}

/// Values read from the obsolete single-profile, top-level config format.
#[derive(Default)]
struct LegacyProfile {
    ssid: String,
    username: String,
    password: String,
    portal_host: String,
    invalid: bool,
}

/// Validated pieces of a staged configuration: interval, profiles keyed by
/// lowercased SSID, and non-fatal load warnings.
type NormalizedStaged = (u64, BTreeMap<String, WifiProfile>, Vec<String>);

impl AppConfig {
    pub fn load() -> Result<Self, String> {
        Self::load_from(&platform::get_config_path())
    }

    /// Loads an encrypted configuration from an explicit path.
    pub fn load_from(path: &Path) -> Result<Self, String> {
        Self::load_from_with(path, false)
    }

    /// Loads the plaintext staging file written by the unprivileged GUI.
    /// Plaintext credentials are expected here, so no migration warning is
    /// emitted; the helper re-encrypts them when it saves the real config.
    pub fn load_stage(path: &Path) -> Result<Self, String> {
        Self::load_from_with(path, true)
    }

    fn load_from_with(path: &Path, plaintext_expected: bool) -> Result<Self, String> {
        match fs::symlink_metadata(path) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    return Err(format!("{:?} is a symlink", path));
                }
                if !metadata.is_file() {
                    return Err(format!("{:?} is not a regular file", path));
                }
                if metadata.len() > MAX_CONFIG_BYTES {
                    return Err(format!(
                        "{:?} is larger than the {} byte limit",
                        path, MAX_CONFIG_BYTES
                    ));
                }
                #[cfg(unix)]
                if plaintext_expected {
                    use std::os::unix::fs::PermissionsExt;
                    if metadata.permissions().mode() & 0o077 != 0 {
                        return Err(format!(
                            "{:?} is accessible by other users; expected mode 0600",
                            path
                        ));
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if plaintext_expected {
                    return Err(format!("{:?} does not exist", path));
                }
                return Ok(Self::default());
            }
            Err(error) => {
                return Err(format!("cannot inspect {:?}: {}", path, error));
            }
        }

        let bytes = fs::read(path).map_err(|error| format!("cannot read {:?}: {}", path, error))?;
        let contents =
            String::from_utf8(bytes).map_err(|_| format!("{:?} is not valid UTF-8", path))?;

        let mut config = Self::default();
        let legacy = if plaintext_expected {
            config.parse_with(&contents, true)
        } else {
            config.parse(&contents)
        };
        config.import_legacy_profile(legacy);
        Ok(config)
    }

    /// Writes the configuration atomically with owner-only permissions.
    pub fn save(&self) -> Result<(), String> {
        self.save_to(&platform::get_config_path())
    }

    /// Writes an encrypted configuration to an explicit path.
    pub fn save_to(&self, path: &Path) -> Result<(), String> {
        self.validate()?;
        let rendered = self.render()?;
        write_atomic(path, rendered.as_bytes())?;
        if platform::effective_system_scope() && path == platform::get_config_path().as_path() {
            self.sync_system_metadata();
        }
        Ok(())
    }

    /// Publishes a password-free redacted profile list for sudo/admin GUIs so
    /// system profiles appear at launch without prompting for authentication.
    pub fn sync_system_metadata(&self) {
        if !platform::effective_system_scope() {
            return;
        }
        let Some(meta_path) = platform::get_system_metadata_path() else {
            return;
        };
        let Ok(dump) = self.render_redacted_dump() else {
            return;
        };
        let _ = write_admin_metadata_atomic(&meta_path, dump.as_bytes());
    }

    /// Reads the password-free redacted system profile dump if present.
    pub fn read_system_metadata_dump() -> Option<String> {
        let path = platform::get_system_metadata_path()?;
        let meta = fs::symlink_metadata(&path).ok()?;
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_CONFIG_BYTES {
            return None;
        }
        fs::read_to_string(&path).ok()
    }

    /// Writes a plaintext staging file for the elevated helper. The caller must
    /// create it in a private directory and delete it after applying.
    pub fn save_plaintext_to(&self, path: &Path) -> Result<(), String> {
        self.validate()?;
        let rendered = self.render_plaintext()?;
        write_atomic(path, rendered.as_bytes())
    }

    /// Picks the profile a one-shot command (test/login/logout) should use.
    ///
    /// SSID is optional: an explicit SSID wins, then the currently connected
    /// SSID, then the only enabled profile (the common one-network case).
    /// With several enabled profiles and no match, the caller must name one.
    pub fn select_profile(
        &self,
        requested_ssid: Option<&str>,
        current_ssid: Option<&str>,
    ) -> Result<&WifiProfile, String> {
        if let Some(ssid) = requested_ssid {
            return self
                .profiles
                .values()
                .find(|profile| profile.ssid.eq_ignore_ascii_case(ssid))
                .ok_or_else(|| format!("Network '{}' is not configured in config.ini.", ssid));
        }
        if let Some(ssid) = current_ssid {
            if let Some(profile) = self
                .profiles
                .values()
                .find(|profile| profile.ssid.eq_ignore_ascii_case(ssid))
            {
                return Ok(profile);
            }
        }
        let enabled: Vec<&WifiProfile> = self
            .profiles
            .values()
            .filter(|profile| profile.enabled)
            .collect();
        match enabled.len() {
            1 => Ok(enabled[0]),
            0 if self.profiles.len() == 1 => Ok(self.profiles.values().next().unwrap()),
            0 if self.profiles.is_empty() => {
                Err("No networks are configured yet.".to_string())
            }
            0 => Err(
                "All configured networks are disabled; name one explicitly.".to_string(),
            ),
            _ => Err(format!(
                "Several networks are configured ({}); name one explicitly.",
                enabled
                    .iter()
                    .map(|profile| profile.ssid.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
        }
    }

    fn validate(&self) -> Result<(), String> {
        if !(MIN_INTERVAL_SEC..=MAX_INTERVAL_SEC).contains(&self.interval_sec) {
            return Err(format!(
                "IntervalSec must be between {} and {}",
                MIN_INTERVAL_SEC, MAX_INTERVAL_SEC
            ));
        }
        if self.profiles.len() > MAX_PROFILES {
            return Err(format!("at most {} profiles can be saved", MAX_PROFILES));
        }
        for profile in self.profiles.values() {
            validate_profile(profile)?;
        }
        Ok(())
    }

    /// Parses INI text into `self`, returning any legacy top-level profile data.
    fn parse(&mut self, contents: &str) -> LegacyProfile {
        self.parse_with(contents, false)
    }

    fn parse_with(&mut self, contents: &str, plaintext_expected: bool) -> LegacyProfile {
        let mut legacy = LegacyProfile::default();
        let mut section = String::new();
        let mut section_display = String::new();
        let mut section_is_new = false;
        let mut invalid_sections = BTreeSet::new();
        let mut saw_plaintext = false;

        for line in contents.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }

            if let Some(name) = parse_section_header(trimmed) {
                if name.chars().count() > MAX_SECTION_CHARS {
                    self.warnings
                        .push("ignored an over-long section name".to_string());
                    section.clear();
                    section_display.clear();
                    section_is_new = false;
                } else if let Some(encoded) = name.strip_prefix(NEW_SECTION_PREFIX) {
                    match base64_decode(encoded).and_then(|bytes| String::from_utf8(bytes).ok()) {
                        Some(decoded) => {
                            section = decoded.to_lowercase();
                            section_display.clear();
                            section_is_new = true;
                        }
                        None => {
                            self.warnings
                                .push("ignored a profile section with an invalid name".to_string());
                            section.clear();
                            section_display.clear();
                            section_is_new = false;
                        }
                    }
                } else {
                    section = name.to_lowercase();
                    section_display = name.to_string();
                    section_is_new = false;
                }
                continue;
            }

            let Some((key, value)) = parse_key_value(trimmed) else {
                continue;
            };

            if (key.eq_ignore_ascii_case("Username") || key.eq_ignore_ascii_case("Password"))
                && !value.is_empty()
                && !value.starts_with("v1:")
                && !value.starts_with("ENC:")
            {
                saw_plaintext = true;
            }

            if section.is_empty() {
                self.apply_global_setting(&mut legacy, key, value);
            } else {
                let display = (!section_is_new).then_some(section_display.as_str());
                self.apply_profile_setting(&section, display, key, value, &mut invalid_sections);
            }
        }

        for key in invalid_sections {
            self.profiles.remove(&key);
        }
        for profile in self.profiles.values() {
            if profile.ssid.is_empty() {
                self.warnings
                    .push("ignored a profile without an SSID".to_string());
            }
        }
        self.profiles.retain(|_, profile| !profile.ssid.is_empty());

        if saw_plaintext && !plaintext_expected {
            self.warnings.push(
                "some credentials were stored in plaintext; save the configuration to encrypt them"
                    .to_string(),
            );
        }

        legacy
    }

    fn apply_global_setting(&mut self, legacy: &mut LegacyProfile, key: &str, value: &str) {
        if key.eq_ignore_ascii_case("IntervalSec") {
            match value.parse::<u64>() {
                Ok(interval) if (MIN_INTERVAL_SEC..=MAX_INTERVAL_SEC).contains(&interval) => {
                    self.interval_sec = interval;
                }
                _ => {
                    self.warnings.push(format!(
                        "IntervalSec '{}' is outside {}..={}; using {}",
                        value, MIN_INTERVAL_SEC, MAX_INTERVAL_SEC, DEFAULT_INTERVAL_SEC
                    ));
                }
            }
        } else if key.eq_ignore_ascii_case("TargetSSID") {
            legacy.ssid = value.to_string();
        } else if key.eq_ignore_ascii_case("Username") {
            match platform::decrypt_credential(value) {
                Ok(plain)
                    if plain.chars().count() <= MAX_USERNAME_CHARS
                        && !plain.chars().any(char::is_control) =>
                {
                    legacy.username = plain;
                }
                Ok(_) => {
                    legacy.invalid = true;
                    self.warnings
                        .push("legacy username is too long; profile skipped".to_string());
                }
                Err(error) => {
                    legacy.invalid = true;
                    self.warnings
                        .push(format!("legacy username cannot be decrypted: {}", error));
                }
            }
        } else if key.eq_ignore_ascii_case("Password") {
            match platform::decrypt_credential(value) {
                Ok(plain)
                    if plain.chars().count() <= MAX_PASSWORD_CHARS
                        && !plain.chars().any(char::is_control) =>
                {
                    legacy.password = plain;
                }
                Ok(_) => {
                    legacy.invalid = true;
                    self.warnings
                        .push("legacy password is too long; profile skipped".to_string());
                }
                Err(error) => {
                    legacy.invalid = true;
                    self.warnings
                        .push(format!("legacy password cannot be decrypted: {}", error));
                }
            }
        } else if key.eq_ignore_ascii_case("PortalHost") {
            legacy.portal_host = value.to_string();
        }
    }

    fn apply_profile_setting(
        &mut self,
        section: &str,
        display: Option<&str>,
        key: &str,
        value: &str,
        invalid_sections: &mut BTreeSet<String>,
    ) {
        if display.is_none() && key.eq_ignore_ascii_case("SSID") {
            if !validate_ssid(value) {
                self.warnings
                    .push(format!("ignored invalid SSID in section '{}'", section));
                invalid_sections.insert(section.to_string());
                return;
            }
            let Some(profile) = self.ensure_profile(section, None) else {
                return;
            };
            profile.ssid = value.to_string();
            return;
        }

        if key.eq_ignore_ascii_case("Username") {
            match platform::decrypt_credential(value) {
                Ok(plain)
                    if plain.chars().count() <= MAX_USERNAME_CHARS
                        && !plain.chars().any(char::is_control) =>
                {
                    if let Some(profile) = self.ensure_profile(section, display) {
                        profile.username = plain;
                    }
                }
                Ok(_) => {
                    self.warnings
                        .push(format!("username in '{}' is invalid or too long", section));
                    invalid_sections.insert(section.to_string());
                }
                Err(error) => {
                    self.warnings.push(format!(
                        "username in '{}' cannot be decrypted: {}",
                        section, error
                    ));
                    invalid_sections.insert(section.to_string());
                }
            }
        } else if key.eq_ignore_ascii_case("Password") {
            match platform::decrypt_credential(value) {
                Ok(plain)
                    if plain.chars().count() <= MAX_PASSWORD_CHARS
                        && !plain.chars().any(char::is_control) =>
                {
                    if let Some(profile) = self.ensure_profile(section, display) {
                        profile.password = plain;
                    }
                }
                Ok(_) => {
                    self.warnings
                        .push(format!("password in '{}' is invalid or too long", section));
                    invalid_sections.insert(section.to_string());
                }
                Err(error) => {
                    self.warnings.push(format!(
                        "password in '{}' cannot be decrypted: {}",
                        section, error
                    ));
                    invalid_sections.insert(section.to_string());
                }
            }
        } else if key.eq_ignore_ascii_case("PortalHost") {
            if value.chars().count() > MAX_PORTAL_CHARS
                || value.chars().any(char::is_control)
                || (!value.is_empty() && validate_portal(value).is_err())
            {
                self.warnings
                    .push(format!("portal URL in '{}' is invalid", section));
                invalid_sections.insert(section.to_string());
                return;
            }
            if let Some(profile) = self.ensure_profile(section, display) {
                profile.portal_host = value.to_string();
            }
        } else if key.eq_ignore_ascii_case("Enabled") {
            let enabled = match value.to_ascii_lowercase().as_str() {
                "true" | "1" | "yes" => true,
                "false" | "0" | "no" => false,
                _ => {
                    self.warnings
                        .push(format!("invalid Enabled value '{}' in '{}'; using true", value, section));
                    true
                }
            };
            if let Some(profile) = self.ensure_profile(section, display) {
                profile.enabled = enabled;
            }
        }
    }

    fn ensure_profile(&mut self, section: &str, display: Option<&str>) -> Option<&mut WifiProfile> {
        if !self.profiles.contains_key(section) {
            if self.profiles.len() >= MAX_PROFILES {
                self.warnings
                    .push(format!("ignored profile '{}': too many profiles", section));
                return None;
            }
            self.profiles.insert(
                section.to_string(),
                WifiProfile {
                    ssid: display.unwrap_or_default().to_string(),
                    enabled: true,
                    ..Default::default()
                },
            );
        }
        self.profiles.get_mut(section)
    }

    /// Converts the legacy top-level profile into a normal profile when needed.
    fn import_legacy_profile(&mut self, legacy: LegacyProfile) {
        if legacy.invalid {
            self.warnings
                .push("legacy top-level profile skipped".to_string());
            return;
        }
        if legacy.ssid.is_empty() {
            return;
        }
        if !validate_ssid(&legacy.ssid) {
            self.warnings
                .push("legacy top-level profile has an invalid SSID".to_string());
            return;
        }

        let key = legacy.ssid.to_lowercase();
        if self.profiles.contains_key(&key) {
            return;
        }
        if self.profiles.len() >= MAX_PROFILES {
            self.warnings
                .push("legacy top-level profile skipped: too many profiles".to_string());
            return;
        }

        let portal_host = if legacy.portal_host.is_empty() {
            platform::get_default_gateway_url()
        } else {
            legacy.portal_host
        };

        self.profiles.insert(
            key,
            WifiProfile {
                ssid: legacy.ssid,
                username: legacy.username,
                password: legacy.password,
                portal_host,
                enabled: true,
            },
        );
    }

    fn normalize_staged(&self, staged: AppConfig) -> Result<NormalizedStaged, String> {
        staged.validate()?;

        let AppConfig {
            interval_sec,
            profiles,
            warnings,
        } = staged;

        let mut normalized = BTreeMap::new();
        for profile in profiles.into_values() {
            let key = profile.ssid.to_lowercase();
            if normalized.contains_key(&key) {
                return Err(format!("duplicate profile for SSID '{}'", profile.ssid));
            }
            normalized.insert(key, profile);
        }

        for (key, profile) in &mut normalized {
            if profile.password.is_empty() {
                match self.profiles.get(key) {
                    Some(existing) => profile.password = existing.password.clone(),
                    None => {
                        return Err(format!(
                            "password required for new profile '{}'",
                            profile.ssid
                        ))
                    }
                }
            }
        }

        Ok((interval_sec, normalized, warnings))
    }

    /// Applies a full staged configuration. Profiles missing from `staged` are
    /// removed. An empty password keeps the existing secret for that SSID; a new
    /// SSID must carry a password. The stage itself is plaintext and is never
    /// written by this method.
    pub fn apply_staged(&mut self, staged: AppConfig) -> Result<(), String> {
        let (interval_sec, normalized, warnings) = self.normalize_staged(staged)?;
        self.interval_sec = interval_sec;
        self.profiles = normalized;
        self.warnings.extend(warnings);
        self.validate()
    }

    /// Upserts staged profiles into the existing configuration without removing
    /// unrelated profiles (used for first-time GUI saves before metadata exists).
    pub fn merge_staged(&mut self, staged: AppConfig) -> Result<(), String> {
        let (interval_sec, normalized, warnings) = self.normalize_staged(staged)?;
        self.interval_sec = interval_sec;
        for (key, profile) in normalized {
            self.profiles.insert(key, profile);
        }
        self.warnings.extend(warnings);
        self.validate()
    }

    /// Machine-readable config for the unprivileged GUI. Never contains
    /// passwords. Fields are tab-separated and cannot contain control
    /// characters (validated), so the format needs no escaping.
    pub fn render_redacted_dump(&self) -> Result<String, String> {
        self.validate()?;
        let mut out = String::from("wifi-auto-login-dump\t2\n");
        out.push_str(&format!("interval\t{}\n", self.interval_sec));
        for profile in self.profiles.values() {
            out.push_str(&format!(
                "profile\t{}\t{}\t{}\t{}\n",
                profile.ssid, profile.username, profile.portal_host, profile.enabled
            ));
        }
        Ok(out)
    }

    fn render(&self) -> Result<String, String> {
        self.render_with(true)
    }

    fn render_plaintext(&self) -> Result<String, String> {
        self.render_with(false)
    }

    fn render_with(&self, encrypt: bool) -> Result<String, String> {
        let mut out = String::new();
        out.push_str(&format!("IntervalSec={}\n\n", self.interval_sec));

        for profile in self.profiles.values() {
            if profile.ssid.is_empty() {
                continue;
            }
            let section = base64_encode(profile.ssid.to_lowercase().as_bytes());
            out.push_str(&format!("[profile.{}]\n", section));
            out.push_str(&format!("SSID={}\n", profile.ssid));
            let (username, password) = if encrypt {
                (
                    platform::encrypt_credential(&profile.username)?,
                    platform::encrypt_credential(&profile.password)?,
                )
            } else {
                (profile.username.clone(), profile.password.clone())
            };
            out.push_str(&format!("Username={}\n", username));
            out.push_str(&format!("Password={}\n", password));
            out.push_str(&format!("PortalHost={}\n", profile.portal_host));
            out.push_str(&format!("Enabled={}\n\n", profile.enabled));
        }

        Ok(out)
    }
}

fn validate_profile(profile: &WifiProfile) -> Result<(), String> {
    if !validate_ssid(&profile.ssid) {
        return Err("SSID is empty, too long, or contains control characters".to_string());
    }
    if profile.username.chars().count() > MAX_USERNAME_CHARS
        || profile.username.chars().any(char::is_control)
    {
        return Err(format!("username for '{}' is invalid", profile.ssid));
    }
    if profile.password.chars().count() > MAX_PASSWORD_CHARS
        || profile.password.chars().any(char::is_control)
    {
        return Err(format!("password for '{}' is invalid or too long", profile.ssid));
    }
    if profile.portal_host.chars().count() > MAX_PORTAL_CHARS
        || profile.portal_host.chars().any(char::is_control)
        || (!profile.portal_host.is_empty() && validate_portal(&profile.portal_host).is_err())
    {
        return Err(format!("portal URL for '{}' is invalid", profile.ssid));
    }
    Ok(())
}

fn validate_ssid(ssid: &str) -> bool {
    !ssid.is_empty()
        && ssid.chars().count() <= MAX_SSID_CHARS
        && !ssid.chars().any(char::is_control)
}

fn write_atomic(path: &Path, contents: &[u8]) -> Result<(), String> {
    let dir = path
        .parent()
        .ok_or_else(|| format!("{:?} has no parent directory", path))?;
    platform::prepare_private_dir(dir)?;

    if let Ok(metadata) = fs::symlink_metadata(path) {
        if metadata.file_type().is_symlink() {
            return Err(format!("{:?} is a symlink", path));
        }
    }

    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("config.ini");
    let temp_path = dir.join(format!(".{}.{}.tmp", file_name, std::process::id()));
    let _ = fs::remove_file(&temp_path);

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let mut file = options
        .open(&temp_path)
        .map_err(|error| format!("cannot create {:?}: {}", temp_path, error))?;
    if let Err(error) = file.write_all(contents).and_then(|_| file.sync_all()) {
        let _ = fs::remove_file(&temp_path);
        return Err(format!("cannot write {:?}: {}", temp_path, error));
    }
    drop(file);

    if let Err(error) = fs::rename(&temp_path, path) {
        let _ = fs::remove_file(&temp_path);
        return Err(format!("cannot replace {:?}: {}", path, error));
    }

    platform::restrict_file_permissions(path)?;

    // Make the rename durable too.
    #[cfg(unix)]
    if let Ok(dir_handle) = fs::File::open(dir) {
        let _ = dir_handle.sync_all();
    }

    Ok(())
}

fn write_admin_metadata_atomic(path: &Path, contents: &[u8]) -> Result<(), String> {
    let dir = path
        .parent()
        .ok_or_else(|| format!("{:?} has no parent directory", path))?;
    platform::prepare_admin_metadata_dir(dir)?;

    if let Ok(metadata) = fs::symlink_metadata(path) {
        if metadata.file_type().is_symlink() {
            return Err(format!("{:?} is a symlink", path));
        }
    }

    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("profiles.tsv");
    let temp_path = dir.join(format!(".{}.{}.tmp", file_name, std::process::id()));
    let _ = fs::remove_file(&temp_path);

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let mut file = options
        .open(&temp_path)
        .map_err(|error| format!("cannot create {:?}: {}", temp_path, error))?;
    if let Err(error) = file.write_all(contents).and_then(|_| file.sync_all()) {
        let _ = fs::remove_file(&temp_path);
        return Err(format!("cannot write {:?}: {}", temp_path, error));
    }
    drop(file);

    if let Err(error) = fs::rename(&temp_path, path) {
        let _ = fs::remove_file(&temp_path);
        return Err(format!("cannot replace {:?}: {}", path, error));
    }
    platform::restrict_admin_metadata_permissions(path)?;
    Ok(())
}

fn parse_section_header(line: &str) -> Option<&str> {
    if line.starts_with('[') && line.ends_with(']') && line.len() >= 2 {
        Some(line[1..line.len() - 1].trim())
    } else {
        None
    }
}

fn parse_key_value(line: &str) -> Option<(&str, &str)> {
    let separator = line.find('=')?;
    let key = line[..separator].trim();
    if key.is_empty() || key.len() > 64 {
        return None;
    }
    Some((key, line[separator + 1..].trim()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_multiple_profiles_case_insensitively() {
        let mut config = AppConfig::default();
        config.parse(
            "IntervalSec=30\n\
             \n\
             [Office-WiFi]\n\
             Username=alice\n\
             Password=secret\n\
             PortalHost=http://10.0.0.1\n\
             \n\
             [Cafe]\n\
             Username=bob\n\
             Password=pw\n\
             PortalHost=http://192.168.1.1\n",
        );

        assert_eq!(config.interval_sec, 30);
        assert_eq!(config.profiles.len(), 2);
        assert_eq!(config.profiles["office-wifi"].ssid, "Office-WiFi");
        assert_eq!(config.profiles["office-wifi"].username, "alice");
        assert_eq!(config.profiles["cafe"].portal_host, "http://192.168.1.1");
    }

    #[test]
    fn select_profile_makes_ssid_optional_for_one_network() {
        let mut config = AppConfig::default();
        config.profiles.insert(
            "home".to_string(),
            test_profile("Home", "alice", "secret", "http://10.0.0.1"),
        );
        // One enabled profile: no SSID needed, connected or not.
        assert_eq!(config.select_profile(None, None).unwrap().ssid, "Home");
        assert_eq!(
            config.select_profile(None, Some("Other")).unwrap().ssid,
            "Home"
        );
        assert_eq!(
            config.select_profile(Some("home"), None).unwrap().ssid,
            "Home"
        );
        assert!(config.select_profile(Some("Nope"), None).is_err());

        config.profiles.insert(
            "cafe".to_string(),
            test_profile("Cafe", "bob", "pw", "http://10.0.0.2"),
        );
        // Several enabled: connected SSID picks, otherwise must name one.
        assert_eq!(
            config.select_profile(None, Some("Cafe")).unwrap().ssid,
            "Cafe"
        );
        assert!(config.select_profile(None, None).is_err());
        assert!(config.select_profile(None, Some("Other")).is_err());
    }

    #[test]
    fn imports_legacy_top_level_profile() {
        let mut config = AppConfig::default();
        let legacy = config.parse(
            "TargetSSID=Home\n\
             Username=alice\n\
             Password=secret\n\
             PortalHost=http://10.0.0.1\n",
        );
        config.import_legacy_profile(legacy);

        assert_eq!(config.profiles.len(), 1);
        assert_eq!(config.profiles["home"].ssid, "Home");
        assert_eq!(config.profiles["home"].username, "alice");
    }

    #[test]
    fn section_profile_wins_over_legacy_values() {
        let mut config = AppConfig::default();
        let legacy = config.parse(
            "TargetSSID=Home\n\
             Username=legacy\n\
             [Home]\n\
             Username=section\n",
        );
        config.import_legacy_profile(legacy);

        assert_eq!(config.profiles.len(), 1);
        assert_eq!(config.profiles["home"].username, "section");
    }

    #[test]
    fn parses_new_profile_sections_with_awkward_ssids() {
        let mut config = AppConfig::default();
        let key = base64_encode("cafe] guest".as_bytes());
        config.parse(&format!(
            "IntervalSec=20\n\
             [profile.{}]\n\
             SSID=Cafe] Guest\n\
             Username=alice\n\
             Password=secret\n\
             PortalHost=http://10.0.0.1\n",
            key
        ));

        assert_eq!(config.profiles.len(), 1);
        assert_eq!(config.profiles["cafe] guest"].ssid, "Cafe] Guest");
    }

    #[test]
    fn rejects_unsafe_or_oversized_values() {
        let mut config = AppConfig::default();
        config.parse(
            "IntervalSec=99999\n\
             [profile.invalid]\n\
             SSID=Bad\u{7f}Name\n\
             Username=alice\n",
        );

        assert_eq!(config.interval_sec, DEFAULT_INTERVAL_SEC);
        assert!(config.profiles.is_empty());
        assert!(!config.warnings.is_empty());
    }

    #[test]
    fn debug_output_hides_passwords() {
        let profile = WifiProfile {
            ssid: "Home".to_string(),
            username: "alice".to_string(),
            password: "super-secret".to_string(),
            portal_host: "http://10.0.0.1".to_string(),
            enabled: true,
        };
        let rendered = format!("{:?}", profile);
        assert!(!rendered.contains("super-secret"));
        assert!(rendered.contains("<redacted>"));
    }

    #[test]
    fn saves_and_reloads_profiles() {
        let mut config = AppConfig::default();
        config.profiles.insert(
            "home".to_string(),
            WifiProfile {
                ssid: "Home".to_string(),
                username: "alice".to_string(),
                password: "secret".to_string(),
                portal_host: "http://10.0.0.1".to_string(),
                enabled: true,
            },
        );

        let rendered = config.render().unwrap();
        assert!(rendered.contains("[profile."));
        assert!(rendered.contains("SSID=Home"));
        assert!(!rendered.contains("Password=secret"));

        let mut reloaded = AppConfig::default();
        reloaded.parse(&rendered);

        assert_eq!(reloaded.interval_sec, DEFAULT_INTERVAL_SEC);
        assert_eq!(reloaded.profiles["home"].ssid, "Home");
        assert_eq!(reloaded.profiles["home"].password, "secret");
        assert_eq!(reloaded.profiles["home"].portal_host, "http://10.0.0.1");
    }

    #[test]
    fn save_rejects_out_of_range_interval() {
        let config = AppConfig {
            interval_sec: 1,
            ..Default::default()
        };
        assert!(config.save().is_err());
    }

    #[test]
    fn save_rejects_control_characters_in_ssid() {
        let mut config = AppConfig::default();
        config.profiles.insert(
            "evil".to_string(),
            WifiProfile {
                ssid: "evil\u{1b}[2J".to_string(),
                username: "alice".to_string(),
                password: "secret".to_string(),
                portal_host: "http://10.0.0.1".to_string(),
                enabled: true,
            },
        );
        assert!(config.save().is_err());
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_is_private_and_leaves_no_temp_files() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "wifi-auto-login-config-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.ini");

        write_atomic(&path, b"one").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "one");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        write_atomic(&path, b"two").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "two");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );

        fs::remove_dir_all(&dir).unwrap();
    }

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("wifi-auto-login-{}-{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn test_profile(ssid: &str, username: &str, password: &str, portal: &str) -> WifiProfile {
        WifiProfile {
            ssid: ssid.to_string(),
            username: username.to_string(),
            password: password.to_string(),
            portal_host: portal.to_string(),
            enabled: true,
        }
    }

    #[test]
    fn saves_and_reloads_enabled_flag() {
        let mut config = AppConfig::default();
        config.profiles.insert(
            "home".to_string(),
            WifiProfile {
                enabled: false,
                ..test_profile("Home", "alice", "secret", "http://10.0.0.1")
            },
        );
        let rendered = config.render_plaintext().unwrap();
        assert!(rendered.contains("Enabled=false"));
        let mut reloaded = AppConfig::default();
        reloaded.parse_with(&rendered, true);
        assert!(!reloaded.profiles["home"].enabled);
    }

    #[test]
    fn save_to_and_load_from_round_trip() {
        let dir = temp_dir("save-load");
        let path = dir.join("config.ini");
        let mut config = AppConfig::default();
        config.profiles.insert(
            "home".to_string(),
            test_profile("Home", "alice", "secret", "http://10.0.0.1"),
        );

        config.save_to(&path).unwrap();
        let reloaded = AppConfig::load_from(&path).unwrap();

        assert_eq!(reloaded.profiles["home"].ssid, "Home");
        assert_eq!(reloaded.profiles["home"].username, "alice");
        assert_eq!(reloaded.profiles["home"].password, "secret");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn plaintext_stage_loads_without_migration_warning() {
        let dir = temp_dir("stage");
        let path = dir.join("stage.ini");
        let mut config = AppConfig::default();
        config.profiles.insert(
            "home".to_string(),
            test_profile("Home", "alice", "secret", "http://10.0.0.1"),
        );

        config.save_plaintext_to(&path).unwrap();
        let contents = fs::read_to_string(&path).unwrap();
        assert!(contents.contains("Password=secret"));

        let staged = AppConfig::load_stage(&path).unwrap();
        assert_eq!(staged.profiles["home"].password, "secret");
        assert!(!staged
            .warnings
            .iter()
            .any(|warning| warning.contains("plaintext")));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn apply_staged_keeps_existing_password_and_removes_absent_profiles() {
        let mut config = AppConfig::default();
        config.profiles.insert(
            "home".to_string(),
            test_profile("Home", "alice", "old", "http://10.0.0.1"),
        );
        config.profiles.insert(
            "cafe".to_string(),
            test_profile("Cafe", "bob", "pw", "http://10.0.0.2"),
        );

        let mut staged = AppConfig {
            interval_sec: 30,
            ..Default::default()
        };
        staged.profiles.insert(
            "home".to_string(),
            test_profile("Home", "alice", "", "http://10.0.0.1"),
        );

        config.apply_staged(staged).unwrap();

        assert_eq!(config.interval_sec, 30);
        assert_eq!(config.profiles.len(), 1);
        assert_eq!(config.profiles["home"].password, "old");
    }

    #[test]
    fn merge_staged_upserts_without_removing_other_profiles() {
        let mut config = AppConfig::default();
        config.profiles.insert(
            "home".to_string(),
            test_profile("Home", "alice", "old", "http://10.0.0.1"),
        );

        let mut staged = AppConfig {
            interval_sec: 45,
            ..Default::default()
        };
        staged.profiles.insert(
            "cafe".to_string(),
            test_profile("Cafe", "bob", "pw", "http://10.0.0.2"),
        );

        config.merge_staged(staged).unwrap();

        assert_eq!(config.interval_sec, 45);
        assert_eq!(config.profiles.len(), 2);
        assert_eq!(config.profiles["home"].password, "old");
        assert_eq!(config.profiles["cafe"].password, "pw");
    }

    #[test]
    fn apply_staged_requires_password_for_new_profile() {
        let mut config = AppConfig::default();
        let mut staged = AppConfig::default();
        staged.profiles.insert(
            "new".to_string(),
            test_profile("New", "alice", "", "http://10.0.0.1"),
        );

        assert!(config.apply_staged(staged).is_err());
    }

    #[test]
    fn apply_staged_rejects_case_insensitive_duplicates() {
        let mut staged = AppConfig::default();
        staged.profiles.insert(
            "a".to_string(),
            test_profile("Cafe", "alice", "one", "http://10.0.0.1"),
        );
        staged.profiles.insert(
            "b".to_string(),
            test_profile("cafe", "bob", "two", "http://10.0.0.2"),
        );

        let mut config = AppConfig::default();
        assert!(config.apply_staged(staged).is_err());
    }

    #[test]
    fn redacted_dump_never_contains_passwords() {
        let mut config = AppConfig::default();
        config.profiles.insert(
            "home".to_string(),
            test_profile("Home", "alice", "super-secret", "http://10.0.0.1"),
        );

        let dump = config.render_redacted_dump().unwrap();
        assert!(!dump.contains("super-secret"));
        assert!(dump.contains("profile\tHome\talice\thttp://10.0.0.1"));
    }

    #[cfg(unix)]
    #[test]
    fn load_from_rejects_symlinks() {
        use std::os::unix::fs::symlink;

        let dir = temp_dir("symlink");
        let target = dir.join("target.ini");
        fs::write(&target, "IntervalSec=15\n").unwrap();
        let link = dir.join("link.ini");
        symlink(&target, &link).unwrap();

        assert!(AppConfig::load_from(&link).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn load_stage_rejects_group_readable_file() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir("stage-mode");
        let path = dir.join("stage.ini");
        let mut config = AppConfig::default();
        config.profiles.insert(
            "home".to_string(),
            test_profile("Home", "alice", "secret", "http://10.0.0.1"),
        );
        config.save_plaintext_to(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

        assert!(AppConfig::load_stage(&path).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn load_stage_missing_file_is_an_error() {
        let dir = temp_dir("stage-missing");
        assert!(AppConfig::load_stage(&dir.join("missing.ini")).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }
}
