#![deny(missing_debug_implementations)]
#![warn(missing_docs)]

//! # `turnfwd`
//!
//! Expose local TCP services through standard **IETF RFC 5766 / RFC 6062 TURN & TURNS**
//! servers (such as [`coturn`](https://github.com/coturn/coturn)), similar to `ssh -R`
//! or `bore local`, using pure standard TURN-TCP allocations.
//!
//! ## How It Works
//!
//! 1. Connects to a `turn://` (TCP) or `turns://` (TLS over TCP) server and sends an
//!    `Allocate(REQUESTED-TRANSPORT = TCP)` request (RFC 6062) authenticated via either
//!    RFC 5389 static credentials or a shared REST secret (`static-auth-secret`).
//! 2. Installs `CreatePermission` for allowed peer IPs (such as a co-located reverse proxy
//!    on `127.0.0.1`) and refreshes the allocation periodically.
//! 3. Whenever a TCP client connects to the allocated relay port on the TURN server, the
//!    server sends a `ConnectionAttempt` indication on the control channel. `turnfwd`
//!    immediately opens a dedicated `turn:` / `turns:` data connection, issues
//!    `ConnectionBind(CONNECTION-ID)`, and bridges the resulting raw TCP stream
//!    bidirectionally to your local service.
//!
//! ## Library Example
//!
//! ```no_run
//! use turnfwd::{ForwarderConfig, TurnAuth, TurnForwarder, TurnServerUri};
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     let server = TurnServerUri::parse("turns://turn.example.com:5349", None)?;
//!     let auth = TurnAuth::shared_secret("my-coturn-static-secret");
//!     let local_addr = "127.0.0.1:8080".parse()?;
//!
//!     let forwarder = TurnForwarder::start(ForwarderConfig::new(server, auth, local_addr)).await?;
//!     println!("Relaying {} -> {}", forwarder.relay_addr(), forwarder.local_addr());
//!
//!     tokio::signal::ctrl_c().await?;
//!     forwarder.shutdown().await;
//!     Ok(())
//! }
//! ```

mod auth;
mod client;
mod error;
mod tls;
mod uri;

pub use auth::{derive_rest_credentials, TurnAuth};
pub use client::{AddressFamily, ForwarderConfig, TurnForwarder};
pub use error::{Result, TurnFwdError};
pub use uri::{parse_local_target, TurnServerUri};
