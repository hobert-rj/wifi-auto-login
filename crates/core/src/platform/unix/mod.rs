//! Helpers shared across Unix platforms (Linux and macOS).

use crate::util::{base64_decode, base64_encode};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use std::fs::{self, File, OpenOptions};
use std::io::{self, IsTerminal, Read, Write};
use std::net::Ipv4Addr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::io::FromRawFd;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;

static ECHO_DISABLED: AtomicBool = AtomicBool::new(false);
static KEY_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

extern "C" {
    fn getuid() -> u32;
    fn geteuid() -> u32;
    fn getgroups(size: i32, list: *mut u32) -> i32;
    fn chown(path: *const std::ffi::c_char, owner: u32, group: u32) -> i32;
    fn socket(domain: i32, type_: i32, protocol: i32) -> i32;
    fn bind(sockfd: i32, addr: *const SockAddrIn, addrlen: u32) -> i32;
    fn connect(sockfd: i32, addr: *const SockAddrIn, addrlen: u32) -> i32;
    fn close(fd: i32) -> i32;
}

#[cfg(target_os = "macos")]
#[repr(C)]
struct SockAddrIn {
    sin_len: u8,
    sin_family: u8,
    sin_port: u16,
    sin_addr: u32,
    sin_zero: [u8; 8],
}

#[cfg(not(target_os = "macos"))]
#[repr(C)]
struct SockAddrIn {
    sin_family: u16,
    sin_port: u16,
    sin_addr: u32,
    sin_zero: [u8; 8],
}

fn sockaddr_in(ip: Ipv4Addr, port_be: u16) -> SockAddrIn {
    #[cfg(target_os = "macos")]
    {
        SockAddrIn {
            sin_len: std::mem::size_of::<SockAddrIn>() as u8,
            sin_family: 2, // AF_INET
            sin_port: port_be,
            sin_addr: u32::from_ne_bytes(ip.octets()),
            sin_zero: [0; 8],
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        SockAddrIn {
            sin_family: 2, // AF_INET
            sin_port: port_be,
            sin_addr: u32::from_ne_bytes(ip.octets()),
            sin_zero: [0; 8],
        }
    }
}

pub fn effective_uid() -> u32 {
    // SAFETY: geteuid takes no arguments and cannot fail.
    unsafe { geteuid() }
}

pub fn is_root() -> bool {
    effective_uid() == 0
}

pub fn now_string() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = secs / 86400;
    let rem_secs = secs % 86400;
    let hours = rem_secs / 3600;
    let mins = (rem_secs % 3600) / 60;
    let s = rem_secs % 60;
    format!("Day {} {:02}:{:02}:{:02} UTC", days, hours, mins, s)
}

pub fn terminal_supports_ansi() -> bool {
    std::io::stdout().is_terminal()
        && std::env::var("NO_COLOR").is_err()
        && std::env::var("TERM").map_or(true, |term| term != "dumb")
}

/// Creates a TCP stream bound to the physical Wi-Fi address, if known.
///
/// When the Wi-Fi address is known, a bind failure is fatal: falling back to an
/// unbound socket would let a TUN/VPN interface capture the portal login.
pub fn create_bound_stream(
    wifi_ip: Option<Ipv4Addr>,
    remote_ip: Ipv4Addr,
    port: u16,
) -> Result<std::net::TcpStream, Box<dyn std::error::Error>> {
    unsafe {
        let sock = socket(2 /* AF_INET */, 1 /* SOCK_STREAM */, 0);
        if sock < 0 {
            return Err("Failed to create socket".into());
        }

        if let Some(ip) = wifi_ip {
            let local_addr = sockaddr_in(ip, 0);
            if bind(sock, &local_addr, std::mem::size_of::<SockAddrIn>() as u32) != 0 {
                close(sock);
                return Err(format!(
                    "Failed to bind to local Wi-Fi address {}; refusing to use another route",
                    ip
                )
                .into());
            }
        }

        let target_addr = sockaddr_in(remote_ip, port.to_be());
        if connect(sock, &target_addr, std::mem::size_of::<SockAddrIn>() as u32) != 0 {
            close(sock);
            return Err("Failed to connect to router directly".into());
        }

        Ok(std::net::TcpStream::from_raw_fd(sock))
    }
}

pub fn stty_path() -> Option<&'static str> {
    ["/bin/stty", "/usr/bin/stty"]
        .iter()
        .copied()
        .find(|path| Path::new(path).is_file())
}

/// Restores terminal echo if the process panics while a password is being read.
pub fn install_panic_hook() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if ECHO_DISABLED.swap(false, Ordering::SeqCst) {
            if let Some(stty) = stty_path() {
                let _ = Command::new(stty)
                    .arg("echo")
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
            eprintln!();
        }
        previous(info);
    }));
}

struct EchoGuard {
    stty: &'static str,
    state: String,
}

impl Drop for EchoGuard {
    fn drop(&mut self) {
        let _ = Command::new(self.stty)
            .arg(&self.state)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        ECHO_DISABLED.store(false, Ordering::SeqCst);
    }
}

fn read_stdin_line() -> Result<String, String> {
    let mut buffer = String::new();
    io::stdin()
        .read_line(&mut buffer)
        .map_err(|error| format!("cannot read password: {}", error))?;
    Ok(buffer
        .trim_end_matches('\n')
        .trim_end_matches('\r')
        .to_string())
}

/// Reads a password from the terminal without echoing it, or from a pipe.
pub fn read_password(prompt: &str) -> Result<String, String> {
    if !io::stdin().is_terminal() {
        return read_stdin_line();
    }

    let stty = stty_path().ok_or("cannot find stty to disable terminal echo")?;
    let output = Command::new(stty)
        .arg("-g")
        .output()
        .map_err(|error| format!("cannot read terminal state: {}", error))?;
    if !output.status.success() {
        return Err("cannot read terminal state (stdin is not a terminal)".to_string());
    }
    let state = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if state.is_empty() {
        return Err("cannot read terminal state".to_string());
    }

    print!("{}", prompt);
    io::stdout()
        .flush()
        .map_err(|error| format!("cannot write prompt: {}", error))?;

    ECHO_DISABLED.store(true, Ordering::SeqCst);
    let guard = EchoGuard { stty, state };
    let status = Command::new(stty)
        .arg("-echo")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    if !status.map(|status| status.success()).unwrap_or(false) {
        drop(guard);
        return Err("cannot disable terminal echo".to_string());
    }

    let result = read_stdin_line();
    drop(guard);
    println!();
    result
}

fn username_for_uid(uid: u32) -> Option<String> {
    let contents = fs::read_to_string("/etc/passwd").ok()?;
    let target = uid.to_string();
    for line in contents.lines() {
        let mut fields = line.split(':');
        let name = fields.next()?;
        let _pw = fields.next()?;
        let uid_str = fields.next()?;
        if uid_str == target && !name.is_empty() {
            return Some(name.to_string());
        }
    }
    None
}

pub fn admin_group_gid(group_names: &[&str]) -> Option<u32> {
    let contents = fs::read_to_string("/etc/group").ok()?;
    for candidate in group_names {
        for line in contents.lines() {
            let mut fields = line.split(':');
            let Some(name) = fields.next() else {
                continue;
            };
            let _pass = fields.next();
            let Some(gid_str) = fields.next() else {
                continue;
            };
            if name == *candidate {
                if let Ok(gid) = gid_str.trim().parse::<u32>() {
                    return Some(gid);
                }
            }
        }
    }
    None
}

/// Checks whether the current user belongs to any of the named Unix groups
/// (for example `sudo`, `wheel`, or `admin`), checking both active process
/// `getgroups(2)` and `/etc/group` membership.
pub fn user_in_admin_groups(group_names: &[&str]) -> bool {
    let Ok(contents) = fs::read_to_string("/etc/group") else {
        return false;
    };
    let current_user = username_for_uid(unsafe { getuid() });
    let mut target_gids = Vec::new();
    for line in contents.lines() {
        let mut fields = line.split(':');
        let Some(name) = fields.next() else {
            continue;
        };
        let _pass = fields.next();
        let Some(gid_str) = fields.next() else {
            continue;
        };
        let members = fields.next().unwrap_or("");
        if group_names.contains(&name) {
            if let Some(ref user) = current_user {
                if members.split(',').any(|member| member.trim() == user) {
                    return true;
                }
            }
            if let Ok(gid) = gid_str.trim().parse::<u32>() {
                target_gids.push(gid);
            }
        }
    }
    if target_gids.is_empty() {
        return false;
    }

    let count = unsafe { getgroups(0, std::ptr::null_mut()) };
    if count <= 0 {
        return false;
    }
    let mut gids = vec![0u32; count as usize];
    let actual = unsafe { getgroups(count, gids.as_mut_ptr()) };
    if actual <= 0 {
        return false;
    }
    gids[..actual as usize]
        .iter()
        .any(|gid| target_gids.contains(gid))
}

/// Creates a directory readable only by root and the admin group (`0750`),
/// falling back to `0700` if no admin group exists.
pub fn prepare_admin_metadata_dir(dir: &Path, group_names: &[&str]) -> Result<(), String> {
    if let Some(gid) = admin_group_gid(group_names) {
        prepare_dir_with_mode(dir, 0o750)?;
        chown_root_group(dir, gid)?;
        Ok(())
    } else {
        prepare_dir_with_mode(dir, 0o700)
    }
}

/// Restricts a metadata file to `0640 root:<admin_group>`, or `0600` if no
/// admin group exists.
pub fn restrict_admin_metadata_permissions(
    path: &Path,
    group_names: &[&str],
) -> Result<(), String> {
    if let Some(gid) = admin_group_gid(group_names) {
        fs::set_permissions(path, fs::Permissions::from_mode(0o640))
            .map_err(|error| format!("cannot restrict {:?}: {}", path, error))?;
        chown_root_group(path, gid)
    } else {
        restrict_file_permissions(path)
    }
}

fn chown_root_group(path: &Path, gid: u32) -> Result<(), String> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| format!("invalid path {:?} for chown", path))?;
    if unsafe { chown(c_path.as_ptr(), 0, gid) } != 0 {
        return Err(format!(
            "cannot set group ownership on {:?}: {}",
            path,
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// Creates `dir` if needed and restricts it to the current user (0700).
pub fn prepare_private_dir(dir: &Path) -> Result<(), String> {
    prepare_dir_with_mode(dir, 0o700)
}

/// Creates a system log directory (`0755`) so non-root UIs can tail activity
/// without elevation while only root can write logs.
pub fn prepare_readable_log_dir(dir: &Path) -> Result<(), String> {
    prepare_dir_with_mode(dir, 0o755)
}

fn prepare_dir_with_mode(dir: &Path, mode: u32) -> Result<(), String> {
    match fs::symlink_metadata(dir) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Err(format!("{:?} is a symlink", dir));
            }
            if !metadata.is_dir() {
                return Err(format!("{:?} is not a directory", dir));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)
                .map_err(|error| format!("cannot create {:?}: {}", dir, error))?;
        }
        Err(error) => return Err(format!("cannot inspect {:?}: {}", dir, error)),
    }

    fs::set_permissions(dir, fs::Permissions::from_mode(mode))
        .map_err(|error| format!("cannot restrict {:?}: {}", dir, error))
}

/// Restricts an existing file to owner read/write (0600).
pub fn restrict_file_permissions(path: &Path) -> Result<(), String> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|error| format!("cannot restrict {:?}: {}", path, error))
}

/// Sets a system log file to owner-writable, world-readable (`0644`).
pub fn restrict_readable_log_permissions(path: &Path) -> Result<(), String> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o644))
        .map_err(|error| format!("cannot restrict {:?}: {}", path, error))
}

pub fn write_ssid_claim(path: &Path, ssid: &str) {
    let Some(parent) = path.parent() else {
        return;
    };
    if !parent.is_dir() {
        return;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let temp = parent.join(format!(".wifi-claim.{}.tmp", std::process::id()));
    let _ = fs::remove_file(&temp);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true).mode(0o644);
    if let Ok(mut file) = options.open(&temp) {
        let payload = format!("{}\n{}\n", now, ssid);
        if file.write_all(payload.as_bytes()).is_ok() {
            let _ = fs::rename(&temp, path);
            return;
        }
    }
    let _ = fs::remove_file(&temp);
}

pub fn read_ssid_claim(path: &Path, max_age_secs: u64) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 512 {
        return None;
    }
    let text = fs::read_to_string(path).ok()?;
    let mut lines = text.lines();
    let ts: u64 = lines.next()?.trim().parse().ok()?;
    let ssid = lines.next()?.trim();
    if ssid.is_empty() || ssid.chars().any(char::is_control) {
        return None;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    if now.saturating_sub(ts) <= max_age_secs {
        Some(ssid.to_string())
    } else {
        None
    }
}

/// Installs the running binary atomically so a currently running daemon keeps
/// its old inode until restart.
pub fn install_binary(exe: &Path, installed: &Path) -> Result<(), String> {
    if exe == installed {
        fs::set_permissions(installed, fs::Permissions::from_mode(0o755)).map_err(|error| {
            format!(
                "failed to set permissions on {}: {}",
                installed.display(),
                error
            )
        })?;
        return Ok(());
    }

    let parent = installed
        .parent()
        .ok_or_else(|| format!("{} has no parent directory", installed.display()))?;
    let temp = parent.join(format!(".wifi-auto-login.{}.tmp", std::process::id()));
    let _ = fs::remove_file(&temp);

    let result = (|| {
        fs::copy(exe, &temp).map_err(|error| {
            format!(
                "failed to copy {} to {}: {}",
                exe.display(),
                temp.display(),
                error
            )
        })?;
        fs::set_permissions(&temp, fs::Permissions::from_mode(0o755)).map_err(|error| {
            format!("failed to set permissions on {}: {}", temp.display(), error)
        })?;
        fs::rename(&temp, installed).map_err(|error| {
            format!(
                "failed to install {} as {}: {}",
                exe.display(),
                installed.display(),
                error
            )
        })?;
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

fn random_bytes<const N: usize>() -> Result<[u8; N], String> {
    let mut buffer = [0u8; N];
    File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut buffer))
        .map_err(|error| format!("cannot read /dev/urandom: {}", error))?;
    Ok(buffer)
}

fn read_key_file(path: &Path) -> Result<[u8; KEY_LEN], String> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| format!("cannot inspect {:?}: {}", path, error))?;
    if !metadata.file_type().is_file() {
        return Err(format!("{:?} is not a regular file", path));
    }
    if metadata.permissions().mode() & 0o077 != 0 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|error| format!("cannot restrict {:?}: {}", path, error))?;
    }

    let bytes = fs::read(path).map_err(|error| format!("cannot read {:?}: {}", path, error))?;
    if bytes.len() != KEY_LEN {
        return Err(format!(
            "{:?} must contain exactly {} bytes (found {})",
            path,
            KEY_LEN,
            bytes.len()
        ));
    }

    let mut key = [0u8; KEY_LEN];
    key.copy_from_slice(&bytes);
    Ok(key)
}

fn create_key(path: &Path) -> Result<[u8; KEY_LEN], String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("{:?} has no parent directory", path))?;
    prepare_private_dir(parent)?;

    let key: [u8; KEY_LEN] = random_bytes()?;
    let seq = KEY_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp = parent.join(format!(".secret.key.{}.{}.tmp", std::process::id(), seq));
    let _ = fs::remove_file(&temp);

    let mut options = OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    let mut file = options
        .open(&temp)
        .map_err(|error| format!("cannot create {:?}: {}", temp, error))?;
    if let Err(error) = file.write_all(&key).and_then(|_| file.sync_all()) {
        let _ = fs::remove_file(&temp);
        return Err(format!("cannot write {:?}: {}", temp, error));
    }
    drop(file);

    let link_result = fs::hard_link(&temp, path);
    let _ = fs::remove_file(&temp);
    match link_result {
        Ok(()) => Ok(key),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => read_key_file(path),
        Err(error) => Err(format!("cannot create {:?}: {}", path, error)),
    }
}

fn load_or_create_key(path: &Path) -> Result<[u8; KEY_LEN], String> {
    match fs::symlink_metadata(path) {
        Ok(_) => read_key_file(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => create_key(path),
        Err(error) => Err(format!("cannot inspect {:?}: {}", path, error)),
    }
}

pub fn seal_with_key(plain: &str, key: &[u8]) -> Result<String, String> {
    let cipher = ChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| "invalid credential key length".to_string())?;
    let nonce_bytes: [u8; NONCE_LEN] = random_bytes()?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let sealed = cipher
        .encrypt(nonce, plain.as_bytes())
        .map_err(|_| "credential encryption failed".to_string())?;

    let mut payload = Vec::with_capacity(NONCE_LEN + sealed.len());
    payload.extend_from_slice(&nonce_bytes);
    payload.extend_from_slice(&sealed);
    Ok(format!("v1:{}", base64_encode(&payload)))
}

pub fn open_with_key(cipher_text: &str, key: &[u8]) -> Result<String, String> {
    let encoded = cipher_text
        .strip_prefix("v1:")
        .ok_or("not a v1 credential")?;
    let payload = base64_decode(encoded).ok_or("credential is not valid base64")?;
    if payload.len() < NONCE_LEN + 16 {
        return Err("credential payload is truncated".to_string());
    }
    let cipher = ChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| "invalid credential key length".to_string())?;
    let (nonce_bytes, sealed) = payload.split_at(NONCE_LEN);
    let plain = cipher
        .decrypt(Nonce::from_slice(nonce_bytes), sealed)
        .map_err(|_| "credential authentication failed".to_string())?;
    String::from_utf8(plain).map_err(|_| "credential is not valid UTF-8".to_string())
}

pub fn encrypt_with_key_file(plain: &str, key_path: &Path) -> Result<String, String> {
    if plain.is_empty() {
        return Ok(String::new());
    }
    let key = load_or_create_key(key_path)?;
    seal_with_key(plain, &key)
}

pub fn decrypt_v1_with_key_file(cipher_text: &str, key_path: &Path) -> Result<String, String> {
    let key = load_or_create_key(key_path)?;
    open_with_key(cipher_text, &key)
}
