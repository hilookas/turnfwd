use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use url::Url;

use crate::error::{Result, TurnFwdError};

/// Parsed `turn:` or `turns:` server endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnServerUri {
    /// Hostname or IP literal of the TURN server.
    pub host: String,
    /// TCP/TLS port of the TURN server (`3478` default for `turn:`, `5349` default for `turns:`).
    pub port: u16,
    /// Whether TLS (`turns:`) is enabled.
    pub use_tls: bool,
    /// TLS SNI hostname (defaults to `host`).
    pub tls_sni: String,
}

impl TurnServerUri {
    /// Parse a TURN URI (`turns://host:5349`, `turns:host:5349`, `turn://host:3478`,
    /// `turn:host:3478`, or bare `host:5349`).
    pub fn parse(raw: &str, tls_sni_override: Option<&str>) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(TurnFwdError::InvalidAddress("empty TURN server URI".into()));
        }

        let lower = trimmed.to_ascii_lowercase();
        let (use_tls, remainder) = if let Some(rest) = lower.strip_prefix("turns:") {
            let orig_rest = &trimmed["turns:".len()..];
            let clean = orig_rest.strip_prefix("//").unwrap_or(orig_rest);
            let _ = rest;
            (true, clean)
        } else if let Some(rest) = lower.strip_prefix("turn:") {
            let orig_rest = &trimmed["turn:".len()..];
            let clean = orig_rest.strip_prefix("//").unwrap_or(orig_rest);
            let _ = rest;
            (false, clean)
        } else if lower.contains("://") {
            return Err(TurnFwdError::InvalidAddress(format!(
                "unsupported URI scheme in '{trimmed}' (expected 'turns://' or 'turn://')"
            )));
        } else {
            // Bare host[:port]: default to TLS (`turns`) unless port is explicitly 3478
            let is_plain_3478 = trimmed.ends_with(":3478");
            (!is_plain_3478, trimmed)
        };

        let authority = remainder.split(['?', '#', '/']).next().unwrap_or("").trim();
        if authority.is_empty() {
            return Err(TurnFwdError::InvalidAddress(format!(
                "missing host in TURN URI '{trimmed}'"
            )));
        }

        let dummy = format!("http://{authority}");
        let parsed = Url::parse(&dummy).map_err(|e| {
            TurnFwdError::InvalidAddress(format!("invalid TURN authority '{authority}': {e}"))
        })?;
        let raw_host = parsed
            .host_str()
            .ok_or_else(|| TurnFwdError::InvalidAddress(format!("missing host in '{trimmed}'")))?;
        // Strip IPv6 brackets `[::1]` -> `::1` for `TcpStream::connect((host, port))`
        let host = raw_host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(raw_host)
            .to_string();
        let default_port = if use_tls { 5349 } else { 3478 };
        let port = parsed.port().unwrap_or(default_port);

        let tls_sni = tls_sni_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| host.clone());

        Ok(Self {
            host,
            port,
            use_tls,
            tls_sni,
        })
    }

    /// Canonical display string (`turns://host:port` or `turn://host:port`).
    pub fn canonical_uri(&self) -> String {
        let scheme = if self.use_tls { "turns" } else { "turn" };
        if self.host.contains(':') {
            format!("{scheme}://[{}]:{}", self.host, self.port)
        } else {
            format!("{scheme}://{}:{}", self.host, self.port)
        }
    }

    /// `(host, port)` tuple suitable for `tokio::net::TcpStream::connect`.
    pub fn connect_target(&self) -> (&str, u16) {
        (&self.host, self.port)
    }
}

/// Parse a local target specification: accepts either a bare TCP port (`"8765"` -> `127.0.0.1:8765`),
/// `"localhost:8765"` -> `127.0.0.1:8765`, or any `SocketAddr` (`"127.0.0.1:8765"`, `"[::1]:8765"`).
pub fn parse_local_target(raw: &str, allow_non_loopback: bool) -> Result<SocketAddr> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(TurnFwdError::InvalidAddress(
            "empty local target address".into(),
        ));
    }

    let addr = if let Ok(port) = s.parse::<u16>() {
        if port == 0 {
            return Err(TurnFwdError::InvalidAddress(
                "local port must be between 1 and 65535".into(),
            ));
        }
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    } else if let Some(port_str) = s.strip_prefix("localhost:") {
        let port: u16 = port_str.parse().map_err(|_| {
            TurnFwdError::InvalidAddress(format!("invalid port in local target '{s}'"))
        })?;
        if port == 0 {
            return Err(TurnFwdError::InvalidAddress(
                "local port must be between 1 and 65535".into(),
            ));
        }
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    } else {
        s.parse::<SocketAddr>().map_err(|e| {
            TurnFwdError::InvalidAddress(format!(
                "invalid local target '{s}' (expected <PORT> or <IP:PORT>): {e}"
            ))
        })?
    };

    if addr.port() == 0 {
        return Err(TurnFwdError::InvalidAddress(
            "local target port cannot be 0".into(),
        ));
    }
    if !allow_non_loopback && !addr.ip().is_loopback() {
        return Err(TurnFwdError::NonLoopbackLocalTarget(addr));
    }

    Ok(addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rfc_and_url_style_turn_uris() {
        let u1 = TurnServerUri::parse("turns:turn.example.com:5349", None).unwrap();
        assert!(u1.use_tls);
        assert_eq!(u1.host, "turn.example.com");
        assert_eq!(u1.port, 5349);
        assert_eq!(u1.canonical_uri(), "turns://turn.example.com:5349");

        let u2 = TurnServerUri::parse("turns://turn.example.com", Some("sni.example.com")).unwrap();
        assert!(u2.use_tls);
        assert_eq!(u2.port, 5349);
        assert_eq!(u2.tls_sni, "sni.example.com");

        let u3 = TurnServerUri::parse("turn://[::1]:3478?transport=tcp", None).unwrap();
        assert!(!u3.use_tls);
        assert_eq!(u3.host, "::1");
        assert_eq!(u3.port, 3478);
    }

    #[test]
    fn parses_local_targets_and_enforces_loopback_by_default() {
        assert_eq!(
            parse_local_target("8765", false).unwrap(),
            "127.0.0.1:8765".parse().unwrap()
        );
        assert_eq!(
            parse_local_target("localhost:3000", false).unwrap(),
            "127.0.0.1:3000".parse().unwrap()
        );
        assert_eq!(
            parse_local_target("[::1]:9000", false).unwrap(),
            "[::1]:9000".parse().unwrap()
        );
        assert!(parse_local_target("192.168.1.10:8080", false).is_err());
        assert!(parse_local_target("192.168.1.10:8080", true).is_ok());
    }
}
