//! HTTP communication with the captive portal.
//!
//! Requests use a socket bound to the physical Wi-Fi IP so that TUN/VPN
//! interfaces cannot intercept traffic to the router.
//!
//! HTTP is the primary transport: most captive portals (MikroTik included) are
//! plain HTTP and some routers only speak it. `https://` is accepted, but this
//! build has no TLS stack yet, so it falls back to HTTP with a warning instead
//! of sending plaintext to port 443. Certificate-verified TLS is planned for
//! the GUI phase.

use crate::config::WifiProfile;
use crate::logging::log_message;
use crate::platform;
use crate::util::url_encode;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::time::Duration;

const SOCKET_TIMEOUT: Duration = Duration::from_secs(6);
const LOGIN_SETTLE_DELAY: Duration = Duration::from_secs(2);
const MAX_RESPONSE_BYTES: u64 = 64 * 1024;
const STATUS_PATH: &str = "/status";
const LOGIN_PATH: &str = "/login";
const LOGOUT_PATH: &str = "/logout?erase-cookie=on";
const LOGIN_DESTINATION: &str = "http://www.google.com";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    Http,
    Https,
}

impl Scheme {
    fn default_port(self) -> u16 {
        match self {
            Scheme::Http => 80,
            Scheme::Https => 443,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortalEndpoint {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    pub explicit_port: bool,
}

/// Parses `host`, `host:port`, `http://host[:port]` or `https://host[:port]`.
///
/// Paths, credentials, IPv6 literals and control characters are rejected: the
/// portal API only ever talks to a host root.
pub fn parse_endpoint(input: &str) -> Result<PortalEndpoint, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("portal URL is empty".to_string());
    }
    if trimmed.chars().any(char::is_control) {
        return Err("portal URL contains control characters".to_string());
    }

    let lower = trimmed.to_ascii_lowercase();
    let (scheme, rest) = if lower.starts_with("http://") {
        (Scheme::Http, &trimmed["http://".len()..])
    } else if lower.starts_with("https://") {
        (Scheme::Https, &trimmed["https://".len()..])
    } else if trimmed.contains("://") {
        return Err("portal URL must start with http:// or https:// (or be a bare host)".to_string());
    } else {
        (Scheme::Http, trimmed)
    };

    let rest = rest.trim_end_matches('/');
    if rest.is_empty() {
        return Err("portal URL has no host".to_string());
    }
    if rest.contains('/') {
        return Err("portal URL must point at the host root, without a path".to_string());
    }
    if rest.chars().any(char::is_whitespace) {
        return Err("portal URL contains whitespace".to_string());
    }
    if rest.contains('@') || rest.contains('?') || rest.contains('#') {
        return Err("portal URL must not contain credentials, a query or a fragment".to_string());
    }

    let mut parts = rest.split(':');
    let host = parts.next().unwrap_or("");
    let port_part = parts.next();
    if parts.next().is_some() {
        return Err(
            "IPv6 and multiple ports are not supported; use an IPv4 address or hostname"
                .to_string(),
        );
    }

    let (port, explicit_port) = match port_part {
        Some(value) => {
            if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err("portal port is not a number".to_string());
            }
            let port = value
                .parse::<u16>()
                .map_err(|_| "portal port is outside 1..=65535".to_string())?;
            if port == 0 {
                return Err("portal port is outside 1..=65535".to_string());
            }
            (port, true)
        }
        None => (scheme.default_port(), false),
    };

    validate_host(host)?;

    Ok(PortalEndpoint {
        scheme,
        host: host.to_string(),
        port,
        explicit_port,
    })
}

/// Validates a portal URL for callers that want feedback before saving.
pub fn validate_portal(portal_host: &str) -> Result<(), String> {
    parse_endpoint(portal_host).map(|_| ())
}

fn validate_host(host: &str) -> Result<(), String> {
    if host.is_empty() || host.len() > 253 {
        return Err("portal host is empty or too long".to_string());
    }
    if host.starts_with('.') || host.ends_with('.') {
        return Err("portal host has an empty label".to_string());
    }
    for label in host.split('.') {
        if label.is_empty() {
            return Err("portal host has an empty label".to_string());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("portal host label starts or ends with '-'".to_string());
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            return Err("portal host contains invalid characters".to_string());
        }
    }
    if host
        .bytes()
        .all(|byte| byte.is_ascii_digit() || byte == b'.')
        && host.parse::<Ipv4Addr>().is_err()
    {
        return Err("portal host looks like an invalid IPv4 address".to_string());
    }
    Ok(())
}

/// Sends one raw HTTP/1.1 request through the physical Wi-Fi interface.
pub fn direct_http_request(
    portal_host: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<String, Box<dyn std::error::Error>> {
    let requested = parse_endpoint(portal_host)?;

    let endpoint = if requested.scheme == Scheme::Https {
        if requested.explicit_port {
            return Err(format!(
                "HTTPS on an explicit port ({}) is not supported by this build; \
                 use http://{}:{} or the default HTTPS port 443",
                requested.port, requested.host, requested.port
            )
            .into());
        }

        static HTTPS_WARNING_LOGGED: std::sync::atomic::AtomicBool =
            std::sync::atomic::AtomicBool::new(false);
        if !HTTPS_WARNING_LOGGED.swap(true, std::sync::atomic::Ordering::Relaxed) {
            log_message(
                &format!(
                    "Portal '{}' is configured with https:// but this build has no TLS support. \
                     Falling back to plain HTTP on port 80 as configured; use http:// to silence this warning.",
                    requested.host
                ),
                "WARN",
            );
        }
        PortalEndpoint {
            scheme: Scheme::Http,
            host: requested.host,
            port: 80,
            explicit_port: false,
        }
    } else {
        requested
    };

    send_http(&endpoint, method, path, body, platform::get_wifi_local_ip())
}

fn send_http(
    endpoint: &PortalEndpoint,
    method: &str,
    path: &str,
    body: Option<&str>,
    wifi_ip: Option<Ipv4Addr>,
) -> Result<String, Box<dyn std::error::Error>> {
    if !path.starts_with('/') || path.contains('\r') || path.contains('\n') {
        return Err("invalid request path".into());
    }

    let remote_ip = resolve_ipv4(&endpoint.host, endpoint.port)?;
    let mut stream = platform::create_bound_stream(wifi_ip, remote_ip, endpoint.port)?;
    let _ = stream.set_read_timeout(Some(SOCKET_TIMEOUT));
    let _ = stream.set_write_timeout(Some(SOCKET_TIMEOUT));

    let request = build_request(
        method,
        path,
        &endpoint.host,
        endpoint.port,
        endpoint.scheme,
        body,
    );
    stream.write_all(request.as_bytes())?;
    read_bounded(&mut stream)
}

fn read_bounded<R: Read>(reader: &mut R) -> Result<String, Box<dyn std::error::Error>> {
    let mut bytes = Vec::new();
    reader.take(MAX_RESPONSE_BYTES).read_to_end(&mut bytes)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

pub fn is_logged_in(portal_host: &str) -> bool {
    match direct_http_request(portal_host, "GET", STATUS_PATH, None) {
        Ok(response) => response.contains("Welcome") || response.contains("You are logged in"),
        Err(_) => false,
    }
}

pub fn do_login(profile: &WifiProfile) -> bool {
    let body = format!(
        "username={}&password={}&dst={}",
        url_encode(&profile.username),
        url_encode(&profile.password),
        LOGIN_DESTINATION
    );

    match direct_http_request(&profile.portal_host, "POST", LOGIN_PATH, Some(&body)) {
        Ok(_) => {
            std::thread::sleep(LOGIN_SETTLE_DELAY);
            is_logged_in(&profile.portal_host)
        }
        Err(error) => {
            log_message(
                &format!("Direct Wi-Fi login error on '{}': {}", profile.ssid, error),
                "ERROR",
            );
            false
        }
    }
}

/// Logs this machine's portal session out, freeing its slot for another
/// device. `erase-cookie=on` stops MikroTik cookie auto-login from silently
/// signing the same browser/machine back in. Callers that also run the
/// daemon must set the logout cooldown first (see `crate::pause`), or the
/// daemon will retake the slot on its next cycle.
///
/// Returns true only when the portal answered the logout request and a
/// follow-up `/status` no longer reports a logged-in session.
pub fn do_logout(profile: &WifiProfile) -> bool {
    match direct_http_request(&profile.portal_host, "GET", LOGOUT_PATH, None) {
        Ok(_) => {
            std::thread::sleep(LOGIN_SETTLE_DELAY);
            !is_logged_in(&profile.portal_host)
        }
        Err(error) => {
            log_message(
                &format!("Direct Wi-Fi logout error on '{}': {}", profile.ssid, error),
                "ERROR",
            );
            false
        }
    }
}

fn resolve_ipv4(host: &str, port: u16) -> Result<Ipv4Addr, Box<dyn std::error::Error>> {
    if let Ok(address) = host.parse::<Ipv4Addr>() {
        return Ok(address);
    }

    let addresses: Vec<SocketAddr> = format!("{}:{}", host, port).to_socket_addrs()?.collect();
    match addresses.into_iter().find(|address| address.is_ipv4()) {
        Some(SocketAddr::V4(address)) => Ok(*address.ip()),
        Some(_) => Err("Expected IPv4".into()),
        None => Err("No IPv4 address resolved".into()),
    }
}

fn build_request(
    method: &str,
    path: &str,
    host: &str,
    port: u16,
    scheme: Scheme,
    body: Option<&str>,
) -> String {
    let host_header = if port == scheme.default_port() {
        host.to_string()
    } else {
        format!("{}:{}", host, port)
    };

    let mut request = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
        method, path, host_header
    );

    if let Some(body) = body {
        request.push_str("Content-Type: application/x-www-form-urlencoded\r\n");
        request.push_str(&format!("Content-Length: {}\r\n\r\n{}", body.len(), body));
    } else {
        request.push_str("\r\n");
    }

    request
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn parses_http_and_bare_endpoints() {
        assert_eq!(
            parse_endpoint("http://10.10.15.1").unwrap(),
            PortalEndpoint {
                scheme: Scheme::Http,
                host: "10.10.15.1".to_string(),
                port: 80,
                explicit_port: false,
            }
        );
        assert_eq!(
            parse_endpoint("10.10.15.1/").unwrap(),
            PortalEndpoint {
                scheme: Scheme::Http,
                host: "10.10.15.1".to_string(),
                port: 80,
                explicit_port: false,
            }
        );
        assert_eq!(
            parse_endpoint("https://portal.local:8443/").unwrap(),
            PortalEndpoint {
                scheme: Scheme::Https,
                host: "portal.local".to_string(),
                port: 8443,
                explicit_port: true,
            }
        );
    }

    #[test]
    fn rejects_unsafe_or_ambiguous_endpoints() {
        for bad in [
            "",
            "http://",
            "http://10.0.0.1/path",
            "http://user@10.0.0.1",
            "http://10.0.0.1:",
            "http://10.0.0.1:0",
            "http://10.0.0.1:99999",
            "http://10.0.0.1:80:90",
            "http://10.0.0.1/a?b",
            "http://10.0.0.1\r\nX: y",
            "http://10. 0.0.1",
            "ftp://10.0.0.1",
            "http://999.999.999.999",
            "http://10.0.0.999",
            "192.168.1",
        ] {
            assert!(parse_endpoint(bad).is_err(), "{:?} should be rejected", bad);
        }
    }

    #[test]
    fn builds_get_and_post_requests() {
        assert_eq!(
            build_request("GET", "/status", "10.0.0.1", 80, Scheme::Http, None),
            "GET /status HTTP/1.1\r\nHost: 10.0.0.1\r\nConnection: close\r\n\r\n"
        );
        assert_eq!(
            build_request("POST", "/login", "10.0.0.1", 80, Scheme::Http, Some("a=b")),
            "POST /login HTTP/1.1\r\nHost: 10.0.0.1\r\nConnection: close\r\n\
             Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 3\r\n\r\na=b"
        );
    }

    #[test]
    fn includes_non_default_port_in_host_header() {
        let request = build_request("GET", "/status", "10.0.0.1", 8080, Scheme::Http, None);
        assert!(request.contains("\r\nHost: 10.0.0.1:8080\r\n"));
    }

    #[test]
    fn response_reading_is_bounded() {
        let oversized = vec![b'a'; (MAX_RESPONSE_BYTES as usize) + 4096];
        let mut cursor = Cursor::new(oversized);
        let response = read_bounded(&mut cursor).unwrap();
        assert_eq!(response.len(), MAX_RESPONSE_BYTES as usize);
    }

    #[test]
    fn does_not_follow_redirects() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut buffer = [0u8; 1024];
            let _ = socket.read(&mut buffer);
            socket
                .write_all(b"HTTP/1.1 302 Found\r\nLocation: http://example.invalid/\r\n\r\n")
                .unwrap();
            drop(socket);

            // A redirect-following client would connect again. Accept must stay
            // empty (WouldBlock) until the test ends.
            listener.set_nonblocking(true).unwrap();
            listener.accept().is_err()
        });

        let endpoint = PortalEndpoint {
            scheme: Scheme::Http,
            host: "127.0.0.1".to_string(),
            port: address.port(),
            explicit_port: true,
        };
        let response =
            send_http(&endpoint, "GET", "/status", None, Some(Ipv4Addr::LOCALHOST)).unwrap();

        assert!(response.contains("302 Found"));
        assert!(server.join().unwrap(), "client followed a redirect");
    }

    #[test]
    fn logout_request_uses_erase_cookie_path() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut buffer = [0u8; 1024];
            let read = socket.read(&mut buffer).unwrap();
            socket
                .write_all(b"HTTP/1.1 200 OK\r\n\r\nYou have logged out")
                .unwrap();
            String::from_utf8_lossy(&buffer[..read]).to_string()
        });

        let endpoint = PortalEndpoint {
            scheme: Scheme::Http,
            host: "127.0.0.1".to_string(),
            port: address.port(),
            explicit_port: true,
        };
        let response = send_http(
            &endpoint,
            "GET",
            LOGOUT_PATH,
            None,
            Some(Ipv4Addr::LOCALHOST),
        )
        .unwrap();
        let request = server.join().unwrap();

        assert!(response.contains("logged out"));
        assert!(request.starts_with("GET /logout?erase-cookie=on HTTP/1.1\r\n"));
    }

    #[test]
    fn sends_request_through_bound_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut buffer = [0u8; 1024];
            let read = socket.read(&mut buffer).unwrap();
            socket.write_all(b"HTTP/1.1 200 OK\r\n\r\nWelcome").unwrap();
            String::from_utf8_lossy(&buffer[..read]).to_string()
        });

        let endpoint = PortalEndpoint {
            scheme: Scheme::Http,
            host: "127.0.0.1".to_string(),
            port: address.port(),
            explicit_port: true,
        };
        let response =
            send_http(&endpoint, "GET", "/status", None, Some(Ipv4Addr::LOCALHOST)).unwrap();
        let request = server.join().unwrap();

        assert!(request.starts_with("GET /status HTTP/1.1\r\n"));
        assert!(request.contains(&format!("Host: 127.0.0.1:{}", address.port())));
        assert!(response.contains("Welcome"));
    }
}
