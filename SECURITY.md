# Security Policy & Threat Model

## Scope and design goals

Wi-Fi Auto-Login stores captive-portal credentials on disk and runs a background
daemon that submits those credentials to local hotspot gateways. Its security
controls target realistic local and network threats without breaking plain-HTTP
captive portals (such as MikroTik routers):

1. **Credential encryption fails closed**
   - **Windows**: DPAPI (`CryptProtectData` with application entropy—user-scoped
     for Personal profiles, `CRYPTPROTECT_LOCAL_MACHINE` for System-wide
     profiles). Encryption or decryption failure aborts the save/load;
     credentials are never silently written in plaintext.
   - **Linux & macOS**: Authenticated encryption (`ChaCha20-Poly1305`) using a
     random 32-byte key stored in `secret.key` (`0600`) inside the `0700`
     config directory. Legacy `ENC:` XOR entries on Linux are migrated on save.

2. **Atomic, permission-first configuration**
   - Configuration directories are created/verified as non-symlink `0700`
     directories (or `SYSTEM` + `Administrators` ACLs via `icacls` on Windows).
   - Config writes go to a `0600` temp file in the same directory, `fsync`,
     atomic `rename`, and directory sync. Symlinked config targets are rejected.

3. **No secrets in process arguments or default output**
   - Passwords are never accepted in CLI `argv` (which is visible to other local
     users in `ps`). `--save-profile` and `--install` read passwords from stdin
     or a no-echo terminal prompt with panic-safe echo restoration.
   - `--get-profile` and `--dump-config` redact/omit passwords unless
     `--show-password` is explicitly passed. `Debug` implementations redact
     passwords.

4. **Bounded portal I/O & VPN-bypass protection**
   - Captive portals are commonly plain HTTP on the local gateway; bare hosts
     and `http://` use HTTP directly.
   - Requests bind the socket to the physical Wi-Fi IPv4 address when known. If
     binding fails, the request aborts instead of falling back to an unbound
     socket that a VPN/TUN interface could intercept.
   - Portal hosts reject control characters, paths, queries, fragments, and
     embedded credentials. Responses are capped at 64 KiB, sockets enforce 6 s
     read/write timeouts, and HTTP redirects are never followed automatically.

5. **Safe privileged operations**
   - System tools (`nmcli`, `ip`, `systemctl`, `stty`, `netsh`, `schtasks`,
     `icacls`, `ipconfig`, `networksetup`, `launchctl`, `pkexec`) are resolved
     from fixed administrator-owned paths only — never via `PATH`.
   - The Slint GUI runs unprivileged. System-scope changes invoke fixed
     subcommands (`--dump-config`, `--apply-config`, `--merge-config`,
     `--daemon-start`, `--daemon-stop`, `--dump-log`, `--test`) through
     `/usr/bin/pkexec` on Linux, `/usr/bin/osascript` (`with administrator
     privileges`) on macOS, and `ShellExecuteExW` (`"runas"` + `--helper-out`
     into a `create_new` result file) on Windows. System-wide controls are
     restricted to users with sudo/admin access, and exclusive private staging
     directories are deleted in every code path. System logs use read-only
     permissions for local users since logs never contain passwords.
   - Per-user daemons verify they own the active console session before acting,
     and active user claims take precedence over system-wide profiles for the
     same SSID without exposing user secrets.
   - Daemon process verification checks `/proc/<pid>/exe` and `/proc/<pid>/cmdline`
     on Linux (or `QueryFullProcessImageNameW` on Windows) before stopping or
     reporting a PID.

6. **Terminal and log sanitization**
   - Control characters and ANSI escape sequences are stripped from SSIDs,
     usernames, portal URLs, and log lines before rendering in the TUI, GUI, or
     activity log (`250 KiB` cap with atomic rotation).

## Known residual risks

- **Plaintext local hop**: Captive portals that only expose HTTP transmit login
  credentials unencrypted over the local Wi-Fi link; this is inherent to
  plain-HTTP hotspots. Explicit `https://` portals currently fall back to HTTP
  port 80 with a logged warning until certificate-verified TLS lands (Phase 4.4).
- **Memory residency**: Passwords in `WifiProfile` reside in process heap memory
  while loaded and are not `mlock`ed or zeroised on drop.
- **Transient plaintext staging (Linux System scope)**: During a System-scope
  GUI save, credentials briefly exist in a `0600` file inside a `0700`
  per-user directory while `pkexec` runs `--apply-config`, then are removed.
- **Windows DPAPI scope**: Machine-scope DPAPI allows any local administrator
  (and `NT AUTHORITY\SYSTEM`) on the machine to decrypt stored system profiles.

## Reporting a vulnerability

Please open a private security advisory or contact the repository maintainer
with reproduction steps and affected platform details before public disclosure.
