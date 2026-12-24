//! Logout cooldown: a persisted pause that stops the daemon retrying login.
//!
//! `wifi-auto-login --logout` writes this file *before* asking the portal to
//! log out, so the daemon cannot retake the freed session slot in between.
//! The file lives next to `config.ini`, so it is scoped exactly like the
//! profiles (personal vs system-wide) and survives a reboot during the
//! cooldown. Contents are either a Unix epoch deadline or `until-resume`.

use crate::platform;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_COOLDOWN_SEC: u64 = 5 * 60;
const MAX_COOLDOWN_SEC: u64 = 30 * 24 * 60 * 60;
const UNTIL_RESUME: &str = "until-resume";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cooldown {
    Timed(u64),
    UntilResume,
}

impl Default for Cooldown {
    fn default() -> Self {
        Cooldown::Timed(DEFAULT_COOLDOWN_SEC)
    }
}

impl Cooldown {
    pub fn describe(&self) -> String {
        match self {
            Cooldown::Timed(secs) => format!("{} cooldown", format_duration(*secs)),
            Cooldown::UntilResume => "paused until --resume".to_string(),
        }
    }
}

/// Parses `5`, `5m`, `300s`, `1h` (a bare number is minutes), plus `0` and
/// `until-resume` for a pause that only `--resume` ends.
pub fn parse_cooldown(input: &str) -> Result<Cooldown, String> {
    let text = input.trim().to_ascii_lowercase();
    if text.is_empty() {
        return Err("cooldown is empty (examples: 5, 5m, 300s, 1h, 0)".to_string());
    }
    if text == "0" || text == UNTIL_RESUME {
        return Ok(Cooldown::UntilResume);
    }

    let (number, multiplier) = if let Some(value) = text.strip_suffix('s') {
        (value, 1u64)
    } else if let Some(value) = text.strip_suffix('m') {
        (value, 60)
    } else if let Some(value) = text.strip_suffix('h') {
        (value, 3600)
    } else {
        (text.as_str(), 60)
    };

    let amount: u64 = number
        .parse()
        .map_err(|_| format!("invalid cooldown '{}' (examples: 5, 5m, 300s, 1h, 0)", input))?;
    if amount == 0 {
        return Ok(Cooldown::UntilResume);
    }
    let secs = amount
        .checked_mul(multiplier)
        .filter(|secs| *secs > 0 && *secs <= MAX_COOLDOWN_SEC)
        .ok_or_else(|| format!("cooldown '{}' is out of range (max 30d)", input))?;
    Ok(Cooldown::Timed(secs))
}

// `is_multiple_of` needs a newer rustc than the legacy 1.77.2 build.
#[allow(clippy::manual_is_multiple_of)]
pub fn format_duration(secs: u64) -> String {
    if secs >= 3600 && secs % 3600 == 0 {
        format!("{}h", secs / 3600)
    } else if secs >= 60 && secs % 60 == 0 {
        format!("{}m", secs / 60)
    } else if secs >= 60 {
        format!("{}m{}s", secs / 60, secs % 60)
    } else {
        format!("{}s", secs)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PauseState {
    NotPaused,
    /// Seconds left before auto-login retries resume.
    Timed(u64),
    UntilResume,
}

impl PauseState {
    pub fn is_paused(&self) -> bool {
        !matches!(self, PauseState::NotPaused)
    }

    pub fn describe(&self) -> String {
        match self {
            PauseState::NotPaused => "not paused".to_string(),
            PauseState::Timed(secs) => {
                format!("paused, retries resume in {}", format_duration(*secs))
            }
            PauseState::UntilResume => "paused until --resume".to_string(),
        }
    }
}

pub fn pause_path() -> PathBuf {
    platform::get_config_path().with_file_name("pause-until")
}

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Starts (or extends) the cooldown. Returns the epoch deadline, or `None`
/// for an until-resume pause.
pub fn set_pause(cooldown: Cooldown) -> Result<Option<u64>, String> {
    set_pause_at(&pause_path(), cooldown, now_epoch())
}

pub fn clear_pause() -> Result<(), String> {
    clear_pause_at(&pause_path())
}

pub fn pause_state() -> PauseState {
    read_pause_at(&pause_path(), now_epoch())
}

fn set_pause_at(path: &Path, cooldown: Cooldown, now: u64) -> Result<Option<u64>, String> {
    let (contents, deadline) = match cooldown {
        Cooldown::Timed(secs) => {
            let deadline = now.saturating_add(secs);
            (format!("{}\n", deadline), Some(deadline))
        }
        Cooldown::UntilResume => (format!("{}\n", UNTIL_RESUME), None),
    };

    let dir = path
        .parent()
        .ok_or_else(|| format!("{:?} has no parent directory", path))?;
    platform::prepare_private_dir(dir)?;
    if let Ok(metadata) = fs::symlink_metadata(path) {
        if metadata.file_type().is_symlink() {
            return Err(format!("{:?} is a symlink", path));
        }
    }

    let temp_path = dir.join(format!(".pause-until.{}.tmp", std::process::id()));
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
    if let Err(error) = file
        .write_all(contents.as_bytes())
        .and_then(|_| file.sync_all())
    {
        let _ = fs::remove_file(&temp_path);
        return Err(format!("cannot write {:?}: {}", temp_path, error));
    }
    drop(file);
    if let Err(error) = fs::rename(&temp_path, path) {
        let _ = fs::remove_file(&temp_path);
        return Err(format!("cannot replace {:?}: {}", path, error));
    }
    platform::restrict_file_permissions(path)?;
    Ok(deadline)
}

fn clear_pause_at(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("cannot remove {:?}: {}", path, error)),
    }
}

fn read_pause_at(path: &Path, now: u64) -> PauseState {
    let Ok(contents) = fs::read_to_string(path) else {
        return PauseState::NotPaused;
    };
    let text = contents.trim();
    if text == UNTIL_RESUME {
        return PauseState::UntilResume;
    }
    match text.parse::<u64>() {
        Ok(deadline) if deadline > now => PauseState::Timed(deadline - now),
        // Expired. Leave the file in place: deleting it here could race a
        // concurrent --logout writing a fresh cooldown and delete that.
        Ok(_) => PauseState::NotPaused,
        // Corrupt contents must not pause auto-login forever.
        Err(_) => PauseState::NotPaused,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cooldown_options() {
        assert_eq!(parse_cooldown("5").unwrap(), Cooldown::Timed(300));
        assert_eq!(parse_cooldown("5m").unwrap(), Cooldown::Timed(300));
        assert_eq!(parse_cooldown("300s").unwrap(), Cooldown::Timed(300));
        assert_eq!(parse_cooldown("1h").unwrap(), Cooldown::Timed(3600));
        assert_eq!(parse_cooldown("0").unwrap(), Cooldown::UntilResume);
        assert_eq!(parse_cooldown("until-resume").unwrap(), Cooldown::UntilResume);
        assert_eq!(Cooldown::default(), Cooldown::Timed(300));
        assert!(parse_cooldown("").is_err());
        assert!(parse_cooldown("soon").is_err());
        assert!(parse_cooldown("-5m").is_err());
        assert!(parse_cooldown("99999h").is_err());
    }

    #[test]
    fn pause_round_trip_and_expiry() {
        let dir = std::env::temp_dir().join(format!("wifi-auto-login-pause-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("pause-until");

        assert_eq!(read_pause_at(&path, 1000), PauseState::NotPaused);

        let deadline = set_pause_at(&path, Cooldown::Timed(300), 1000).unwrap();
        assert_eq!(deadline, Some(1300));
        assert_eq!(read_pause_at(&path, 1100), PauseState::Timed(200));
        assert_eq!(read_pause_at(&path, 1300), PauseState::NotPaused);

        assert_eq!(set_pause_at(&path, Cooldown::UntilResume, 1000).unwrap(), None);
        assert_eq!(read_pause_at(&path, 9_999_999), PauseState::UntilResume);

        clear_pause_at(&path).unwrap();
        assert_eq!(read_pause_at(&path, 1000), PauseState::NotPaused);
        clear_pause_at(&path).unwrap();

        fs::write(&path, "garbage\n").unwrap();
        assert_eq!(read_pause_at(&path, 1000), PauseState::NotPaused);

        fs::remove_dir_all(&dir).unwrap();
    }
}
