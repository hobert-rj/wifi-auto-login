//! Append-only activity log with size-based rotation.
//!
//! Log lines are sanitised and length-capped so router-controlled text cannot
//! inject terminal escapes or forge entries. The log directory is private and
//! the file is owner-only; rotation replaces the file atomically.

use crate::platform;
use crate::util::{sanitize_display, truncate_display};
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

const MAX_LOG_BYTES: u64 = 250 * 1024;
const MAX_LINE_CHARS: usize = 2000;
const ROTATED_LINE_COUNT: usize = 200;
const ROTATE_READ_BYTES: u64 = 512 * 1024;

static FILE_SECURED: AtomicBool = AtomicBool::new(false);
static DIR_SECURED: AtomicBool = AtomicBool::new(false);

/// Prints to stdout and appends the same line to the platform log file.
pub fn log_message(msg: &str, level: &str) {
    let message = truncate_display(&sanitize_display(msg), MAX_LINE_CHARS);
    let line = format!(
        "[{}] [{}] {}\n",
        platform::now_string(),
        sanitize_display(level),
        message
    );
    print!("{}", line);
    let _ = std::io::stdout().flush();

    let log_path = platform::get_log_path();
    append_line(&log_path, &line);
    rotate_if_needed(&log_path);
}

/// Returns the last `max_bytes` of the platform log, dropping a partial first
/// line. A missing log file is not an error: it simply means no activity yet.
pub fn read_log_tail(max_bytes: u64) -> Result<String, String> {
    read_tail_from(&platform::get_log_path(), max_bytes)
}

/// Returns the last `max_bytes` of the system daemon log without requiring
/// elevation when readable by the current user.
pub fn read_system_log_tail(max_bytes: u64) -> Result<String, String> {
    read_tail_from(&platform::get_system_log_path(), max_bytes)
}

fn read_tail_from(path: &Path, max_bytes: u64) -> Result<String, String> {
    let mut file = match fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(String::new());
        }
        Err(error) => return Err(format!("cannot open {:?}: {}", path, error)),
    };
    let len = file
        .metadata()
        .map_err(|error| format!("cannot stat {:?}: {}", path, error))?
        .len();
    let start = len.saturating_sub(max_bytes);
    if start > 0 {
        file.seek(SeekFrom::Start(start))
            .map_err(|error| format!("cannot seek {:?}: {}", path, error))?;
    }
    let mut bytes = Vec::new();
    file.take(max_bytes)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("cannot read {:?}: {}", path, error))?;

    let text = String::from_utf8_lossy(&bytes);
    let mut lines: Vec<&str> = text.lines().collect();
    if start > 0 && !lines.is_empty() {
        lines.remove(0);
    }
    Ok(lines.join("\n"))
}

fn append_line(log_path: &Path, line: &str) {
    let Some(dir) = log_path.parent() else {
        return;
    };
    let is_system_log = platform::effective_system_scope() && log_path == platform::get_system_log_path();
    if !DIR_SECURED.load(Ordering::Relaxed) {
        let dir_result = if is_system_log {
            platform::prepare_readable_log_dir(dir)
        } else {
            platform::prepare_private_dir(dir)
        };
        if dir_result.is_err() {
            return;
        }
        DIR_SECURED.store(true, Ordering::Relaxed);
    }

    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(if is_system_log { 0o644 } else { 0o600 });
    }

    let Ok(mut file) = options.open(log_path) else {
        return;
    };
    if file.write_all(line.as_bytes()).is_ok() && !FILE_SECURED.swap(true, Ordering::Relaxed) {
        if is_system_log {
            let _ = platform::restrict_readable_log_permissions(log_path);
        } else {
            let _ = platform::restrict_file_permissions(log_path);
        }
    }
}

fn rotate_if_needed(log_path: &Path) {
    let Ok(metadata) = fs::metadata(log_path) else {
        return;
    };
    if metadata.len() <= MAX_LOG_BYTES {
        return;
    }

    let Ok(mut file) = fs::File::open(log_path) else {
        return;
    };
    let start = metadata.len().saturating_sub(ROTATE_READ_BYTES);
    if file.seek(SeekFrom::Start(start)).is_err() {
        return;
    }
    let mut bytes = Vec::new();
    if file
        .take(ROTATE_READ_BYTES)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return;
    }

    let content = String::from_utf8_lossy(&bytes);
    let mut lines: Vec<&str> = content.lines().collect();
    // The first line is probably cut in the middle of a byte when seeking.
    if start > 0 && !lines.is_empty() {
        lines.remove(0);
    }
    if lines.len() <= ROTATED_LINE_COUNT {
        return;
    }

    let recent = &lines[lines.len() - ROTATED_LINE_COUNT..];
    let mut rendered = recent.join("\n");
    rendered.push('\n');

    let is_system_log = platform::effective_system_scope() && log_path == platform::get_system_log_path();
    let temp_path = log_path.with_file_name(format!(".hotspot.log.{}", std::process::id()));
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(if is_system_log { 0o644 } else { 0o600 });
    }

    if let Ok(mut temp) = options.open(&temp_path) {
        if temp
            .write_all(rendered.as_bytes())
            .and_then(|_| temp.sync_all())
            .is_err()
        {
            let _ = fs::remove_file(&temp_path);
            return;
        }
        drop(temp);
        if fs::rename(&temp_path, log_path).is_ok() {
            if is_system_log {
                let _ = platform::restrict_readable_log_permissions(log_path);
            } else {
                let _ = platform::restrict_file_permissions(log_path);
            }
            FILE_SECURED.store(true, Ordering::Relaxed);
        } else {
            let _ = fs::remove_file(&temp_path);
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn rotation_keeps_the_most_recent_lines() {
        let dir =
            std::env::temp_dir().join(format!("wifi-auto-login-log-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("hotspot.log");

        let mut content = String::new();
        for index in 0..40_000 {
            content.push_str(&format!("line {}\n", index));
        }
        fs::write(&path, content).unwrap();
        assert!(fs::metadata(&path).unwrap().len() > MAX_LOG_BYTES);

        rotate_if_needed(&path);

        let rotated = fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = rotated.lines().collect();
        assert_eq!(lines.len(), ROTATED_LINE_COUNT);
        assert_eq!(lines.first(), Some(&"line 39800"));
        assert_eq!(lines.last(), Some(&"line 39999"));
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn tail_reading_drops_the_partial_first_line() {
        let dir =
            std::env::temp_dir().join(format!("wifi-auto-login-tail-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("hotspot.log");
        fs::write(&path, "first line\nsecond line\nthird line\n").unwrap();

        assert_eq!(read_tail_from(&path, 20).unwrap(), "third line");
        assert_eq!(read_tail_from(&path, 0).unwrap(), "");
        assert_eq!(read_tail_from(&dir.join("missing.log"), 20).unwrap(), "");

        fs::remove_dir_all(&dir).unwrap();
    }
}
