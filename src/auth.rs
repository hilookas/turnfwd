use std::time::{SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::STANDARD as B64_STD, Engine as _};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use turn_types::TurnCredentials;

use crate::error::{Result, TurnFwdError};

type HmacSha1 = Hmac<Sha1>;

/// Authentication mode for connecting to a TURN / TURNS server.
#[derive(Debug, Clone)]
pub enum TurnAuth {
    /// Standard RFC 5389 Long-Term Credentials (`username` + `password`).
    Static {
        /// Static TURN username.
        username: String,
        /// Static TURN password.
        password: String,
    },

    /// Shared-secret REST credentials (`draft-uberti-behave-turn-rest-00`),
    /// compatible with `coturn`'s `use-auth-secret` / `static-auth-secret`.
    SharedSecret {
        /// Shared secret configured on the TURN server (`static-auth-secret`).
        secret: String,
        /// Optional client tag appended after `<expiry_unix_ts>:` (defaults to `"turnfwd"`).
        identity: String,
        /// Credential validity window in seconds (defaults to 365 days for long-lived tunnels).
        ttl_secs: u64,
    },
}

impl TurnAuth {
    /// Construct static RFC 5389 long-term credentials.
    pub fn static_credentials(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self::Static {
            username: username.into(),
            password: password.into(),
        }
    }

    /// Construct shared-secret credentials compatible with `coturn` `static-auth-secret`.
    pub fn shared_secret(secret: impl Into<String>) -> Self {
        Self::SharedSecret {
            secret: secret.into(),
            identity: "turnfwd".to_string(),
            ttl_secs: 365 * 86_400,
        }
    }

    /// Resolve into concrete `(username, password)` [`TurnCredentials`] for a session.
    pub fn resolve(&self) -> Result<TurnCredentials> {
        match self {
            Self::Static { username, password } => {
                if username.trim().is_empty() {
                    return Err(TurnFwdError::AuthConfig(
                        "TURN username must not be empty".into(),
                    ));
                }
                Ok(TurnCredentials::new(username.trim(), password))
            }
            Self::SharedSecret {
                secret,
                identity,
                ttl_secs,
            } => {
                let secret = secret.trim();
                if secret.is_empty() {
                    return Err(TurnFwdError::AuthConfig(
                        "TURN shared secret must not be empty".into(),
                    ));
                }
                let (user, pass) = derive_rest_credentials(secret, identity.trim(), *ttl_secs)?;
                Ok(TurnCredentials::new(&user, &pass))
            }
        }
    }
}

/// Derive ephemeral `(username, password)` credentials from a shared TURN secret per
/// `draft-uberti-behave-turn-rest-00` (`HMAC-SHA1("<expiry_ts>:<identity>", secret)`).
pub fn derive_rest_credentials(
    secret: &str,
    identity: &str,
    ttl_secs: u64,
) -> Result<(String, String)> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let expiry = now.saturating_add(ttl_secs.max(60));
    let username = if identity.is_empty() {
        format!("{expiry}")
    } else {
        format!("{expiry}:{identity}")
    };
    let mut mac = HmacSha1::new_from_slice(secret.as_bytes())
        .map_err(|e| TurnFwdError::AuthConfig(format!("invalid HMAC secret: {e}")))?;
    mac.update(username.as_bytes());
    let password = B64_STD.encode(mac.finalize().into_bytes());
    Ok((username, password))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rest_credentials_match_rfc_draft_format() {
        let (user, pass) = derive_rest_credentials("my-static-secret", "alice", 3600).unwrap();
        let (ts_part, id_part) = user.split_once(':').expect("colon separator");
        assert_eq!(id_part, "alice");
        assert!(ts_part.parse::<u64>().unwrap() > 1_700_000_000);

        let mut mac = HmacSha1::new_from_slice(b"my-static-secret").unwrap();
        mac.update(user.as_bytes());
        assert_eq!(pass, B64_STD.encode(mac.finalize().into_bytes()));
    }
}
