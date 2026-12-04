#![allow(
    non_snake_case,
    non_camel_case_types,
    clippy::upper_case_acronyms,
    dead_code
)]

pub type BOOL = i32;

#[repr(C)]
pub struct DATA_BLOB {
    pub cbData: u32,
    pub pbData: *mut u8,
}

#[repr(C)]
pub struct SYSTEMTIME {
    pub wYear: u16,
    pub wMonth: u16,
    pub wDayOfWeek: u16,
    pub wDay: u16,
    pub wHour: u16,
    pub wMinute: u16,
    pub wSecond: u16,
    pub wMilliseconds: u16,
}

#[repr(C)]
pub struct SockAddrIn {
    pub sin_family: u16,
    pub sin_port: u16,
    pub sin_addr: u32,
    pub sin_zero: [u8; 8],
}

#[repr(C)]
pub struct PROCESSENTRY32W {
    pub dwSize: u32,
    pub cntUsage: u32,
    pub th32ProcessID: u32,
    pub th32DefaultHeapID: usize,
    pub th32ModuleID: u32,
    pub cntThreads: u32,
    pub th32ParentProcessID: u32,
    pub pcPriClassBase: i32,
    pub dwFlags: u32,
    pub szExeFile: [u16; 260],
}

pub const TH32CS_SNAPPROCESS: u32 = 0x00000002;
pub const PROCESS_TERMINATE: u32 = 0x0001;
pub const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

// Console input / output
pub const STD_INPUT_HANDLE: u32 = 0xFFFFFFF6; // (DWORD)-10
pub const STD_OUTPUT_HANDLE: u32 = 0xFFFFFFF5; // (DWORD)-11
pub const ENABLE_ECHO_INPUT: u32 = 0x0004;
pub const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;

pub const CRYPTPROTECT_LOCAL_MACHINE: u32 = 0x4;
pub const TOKEN_QUERY: u32 = 0x0008;
pub const TOKEN_ELEVATION_TYPE_CLASS: u32 = 18;
pub const TOKEN_ELEVATION_TYPE_FULL: u32 = 2;
pub const TOKEN_ELEVATION_TYPE_LIMITED: u32 = 3;
pub const TOKEN_ELEVATION_CLASS: u32 = 20;

#[link(name = "kernel32")]
extern "system" {
    pub fn GetCurrentProcess() -> isize;
    pub fn GetCurrentProcessId() -> u32;
    pub fn SetProcessWorkingSetSize(
        hProcess: isize,
        dwMinimumWorkingSetSize: usize,
        dwMaximumWorkingSetSize: usize,
    ) -> BOOL;
    pub fn LocalFree(hMem: *mut std::ffi::c_void) -> *mut std::ffi::c_void;
    pub fn GetLocalTime(lpSystemTime: *mut SYSTEMTIME);
    pub fn CreateToolhelp32Snapshot(dwFlags: u32, th32ProcessID: u32) -> isize;
    pub fn Process32FirstW(hSnapshot: isize, lppe: *mut PROCESSENTRY32W) -> BOOL;
    pub fn Process32NextW(hSnapshot: isize, lppe: *mut PROCESSENTRY32W) -> BOOL;
    pub fn OpenProcess(dwDesiredAccess: u32, bInheritHandle: BOOL, dwProcessId: u32) -> isize;
    pub fn TerminateProcess(hProcess: isize, uExitCode: u32) -> BOOL;
    pub fn CloseHandle(hObject: isize) -> BOOL;
    pub fn GetLastError() -> u32;
    pub fn GetSystemDirectoryW(lpBuffer: *mut u16, uSize: u32) -> u32;
    pub fn QueryFullProcessImageNameW(
        hProcess: isize,
        dwFlags: u32,
        lpExeName: *mut u16,
        lpdwSize: *mut u32,
    ) -> BOOL;
    pub fn GetStdHandle(nStdHandle: u32) -> isize;
    pub fn GetConsoleMode(hConsoleHandle: isize, lpMode: *mut u32) -> BOOL;
    pub fn SetConsoleMode(hConsoleHandle: isize, dwMode: u32) -> BOOL;
    pub fn WTSGetActiveConsoleSessionId() -> u32;
    pub fn ProcessIdToSessionId(dwProcessId: u32, pSessionId: *mut u32) -> BOOL;
}

#[link(name = "advapi32")]
extern "system" {
    pub fn OpenProcessToken(
        ProcessHandle: isize,
        DesiredAccess: u32,
        TokenHandle: *mut isize,
    ) -> BOOL;
    pub fn GetTokenInformation(
        TokenHandle: isize,
        TokenInformationClass: u32,
        TokenInformation: *mut std::ffi::c_void,
        TokenInformationLength: u32,
        ReturnLength: *mut u32,
    ) -> BOOL;
}

#[link(name = "wtsapi32")]
extern "system" {
    pub fn WTSQueryUserToken(SessionId: u32, phToken: *mut isize) -> BOOL;
}

#[link(name = "userenv")]
extern "system" {
    pub fn GetUserProfileDirectoryW(
        hToken: isize,
        lpProfileDir: *mut u16,
        lpcchSize: *mut u32,
    ) -> BOOL;
}

#[link(name = "crypt32")]
extern "system" {
    pub fn CryptProtectData(
        pDataIn: *const DATA_BLOB,
        szDataDescr: *const u16,
        pOptionalEntropy: *const DATA_BLOB,
        pvReserved: *mut std::ffi::c_void,
        pPromptStruct: *mut std::ffi::c_void,
        dwFlags: u32,
        pDataOut: *mut DATA_BLOB,
    ) -> BOOL;
    pub fn CryptUnprotectData(
        pDataIn: *const DATA_BLOB,
        ppszDataDescr: *mut *mut u16,
        pOptionalEntropy: *const DATA_BLOB,
        pvReserved: *mut std::ffi::c_void,
        pPromptStruct: *mut std::ffi::c_void,
        dwFlags: u32,
        pDataOut: *mut DATA_BLOB,
    ) -> BOOL;
}

#[link(name = "ws2_32")]
extern "system" {
    pub fn WSAStartup(wVersionRequired: u16, lpWSAData: *mut u8) -> i32;
    pub fn socket(af: i32, tp: i32, protocol: i32) -> usize;
    pub fn bind(s: usize, name: *const SockAddrIn, namelen: i32) -> i32;
    pub fn connect(s: usize, name: *const SockAddrIn, namelen: i32) -> i32;
    pub fn closesocket(s: usize) -> i32;
}

/// Converts a Rust string to a null-terminated UTF-16 buffer.
pub fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Converts a null-terminated UTF-16 buffer to a Rust string.
pub fn from_wide(w: &[u16]) -> String {
    let len = w.iter().position(|&c| c == 0).unwrap_or(w.len());
    String::from_utf16_lossy(&w[..len])
}

pub fn kill_other_daemon_instances(my_pid: u32, allowed_paths: &[std::path::PathBuf]) {
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == -1 || snap == 0 {
            return;
        }

        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let name = from_wide(&entry.szExeFile).to_lowercase();
                if name.starts_with("wifi-auto-login") && entry.th32ProcessID != my_pid {
                    if let Some(image) = process_image_path(entry.th32ProcessID) {
                        if path_matches(&image, allowed_paths) {
                            let h_proc = OpenProcess(PROCESS_TERMINATE, 0, entry.th32ProcessID);
                            if h_proc != 0 {
                                TerminateProcess(h_proc, 1);
                                CloseHandle(h_proc);
                            }
                        }
                    }
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
}

pub fn is_daemon_running(my_pid: u32, allowed_paths: &[std::path::PathBuf]) -> bool {
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == -1 || snap == 0 {
            return false;
        }

        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut running = false;

        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let name = from_wide(&entry.szExeFile).to_lowercase();
                if name.starts_with("wifi-auto-login") && entry.th32ProcessID != my_pid {
                    if let Some(image) = process_image_path(entry.th32ProcessID) {
                        if path_matches(&image, allowed_paths) {
                            running = true;
                            break;
                        }
                    }
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
        running
    }
}

fn process_image_path(pid: u32) -> Option<std::path::PathBuf> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle == 0 {
            return None;
        }
        let mut buffer = [0u16; 1024];
        let mut size = buffer.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut size);
        CloseHandle(handle);
        if ok == 0 || size == 0 {
            return None;
        }
        Some(std::path::PathBuf::from(from_wide(
            &buffer[..size as usize],
        )))
    }
}

fn path_matches(image: &std::path::Path, allowed_paths: &[std::path::PathBuf]) -> bool {
    let image = image.to_string_lossy();
    allowed_paths
        .iter()
        .any(|allowed| image.eq_ignore_ascii_case(&allowed.to_string_lossy()))
}

/// Returns true only when the current process token is actually elevated.
///
/// `IsUserAnAdmin` must not be used for this: it reports membership in the
/// Administrators group, so a UAC-filtered admin token can look "admin" while
/// the process still has no administrative rights.
pub fn is_process_elevated() -> bool {
    unsafe {
        let mut token: isize = 0;
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 || token == 0 {
            return false;
        }
        let mut elevated: u32 = 0;
        let mut len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TOKEN_ELEVATION_CLASS,
            (&mut elevated as *mut u32).cast(),
            std::mem::size_of::<u32>() as u32,
            &mut len,
        );
        CloseHandle(token);
        ok != 0 && elevated != 0
    }
}

pub fn can_elevate_uac() -> bool {
    unsafe {
        let mut token: isize = 0;
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 || token == 0 {
            return false;
        }
        let mut elevation_type: u32 = 0;
        let mut len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TOKEN_ELEVATION_TYPE_CLASS,
            (&mut elevation_type as *mut u32).cast(),
            std::mem::size_of::<u32>() as u32,
            &mut len,
        );
        CloseHandle(token);
        ok != 0
            && (elevation_type == TOKEN_ELEVATION_TYPE_FULL
                || elevation_type == TOKEN_ELEVATION_TYPE_LIMITED)
    }
}

pub fn is_active_console_session() -> bool {
    unsafe {
        let active = WTSGetActiveConsoleSessionId();
        if active == u32::MAX {
            return false;
        }
        let mut current = 0u32;
        if ProcessIdToSessionId(GetCurrentProcessId(), &mut current) == 0 {
            return true;
        }
        current == active
    }
}

/// Returns the profile directory (e.g. `C:\Users\alice`) of the user logged into
/// the active interactive console session. Only succeeds when called from
/// `NT AUTHORITY\SYSTEM`.
pub fn active_console_user_profile_dir() -> Option<std::path::PathBuf> {
    unsafe {
        let session_id = WTSGetActiveConsoleSessionId();
        if session_id == u32::MAX {
            return None;
        }
        let mut token: isize = 0;
        if WTSQueryUserToken(session_id, &mut token) == 0 || token == 0 {
            return None;
        }
        let mut buffer = [0u16; 1024];
        let mut size = buffer.len() as u32;
        let ok = GetUserProfileDirectoryW(token, buffer.as_mut_ptr(), &mut size);
        CloseHandle(token);
        if ok == 0 || size == 0 {
            return None;
        }
        Some(std::path::PathBuf::from(from_wide(&buffer)))
    }
}
