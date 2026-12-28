use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use anyhow::{bail, Context as _};
use clap::Parser;
use serde::Serialize;
use turnfwd::{
    parse_local_target, AddressFamily, ForwarderConfig, TurnAuth, TurnForwarder, TurnServerUri,
};

#[derive(Debug, Parser)]
#[command(
    name = "turnfwd",
    version,
    about = "Expose local TCP ports through standard RFC 6062 TURN / TURNS servers",
    after_help = "EXAMPLES:\n  \
        turnfwd 8080 --turn turns://turn.example.com:5349 --secret $TURN_SECRET\n  \
        turnfwd 127.0.0.1:3000 --turn turns://turn.example.com:5349 -u alice -p s3cr3t --json"
)]
struct Cli {
    /// Local TCP port or `IP:PORT` to expose (e.g. `8080` or `127.0.0.1:8080`)
    #[arg(value_name = "LOCAL")]
    local_pos: Option<String>,

    /// Local TCP port or `IP:PORT` to expose (alternative to positional `[LOCAL]`)
    #[arg(
        short = 'l',
        long = "local",
        env = "TURN_LOCAL",
        value_name = "ADDR_OR_PORT"
    )]
    local_flag: Option<String>,

    /// TURN / TURNS server URI (`turns://host:5349` or `turn://host:3478`)
    #[arg(short = 't', long = "turn", env = "TURN_URL", value_name = "URI")]
    turn: String,

    /// Shared TURN secret (`coturn` `static-auth-secret` / `draft-uberti-behave-turn-rest-00`)
    #[arg(
        short = 's',
        long = "secret",
        visible_alias = "token",
        env = "TURN_SECRET",
        hide_env_values = true
    )]
    secret: Option<String>,

    /// Static TURN username (RFC 5389 long-term credentials, or user tag when combined with `--secret`)
    #[arg(short = 'u', long = "username", env = "TURN_USERNAME")]
    username: Option<String>,

    /// Static TURN password (RFC 5389 long-term credentials)
    #[arg(
        short = 'p',
        long = "password",
        env = "TURN_PASSWORD",
        hide_env_values = true
    )]
    password: Option<String>,

    /// Peer IP(s) authorized via RFC 5766 `CreatePermission` (defaults to `127.0.0.1`, or `::1` with `--ipv6`)
    #[arg(long = "allow-peer", value_name = "IP")]
    allow_peers: Vec<IpAddr>,

    /// Do not send any `CreatePermission` requests (useful when `coturn` runs with `server-relay` only)
    #[arg(long = "no-default-peer")]
    no_default_peer: bool,

    /// Request an IPv6 relay allocation instead of IPv4
    #[arg(long = "ipv6")]
    ipv6: bool,

    /// Requested TURN allocation lifetime in seconds
    #[arg(long = "lifetime", default_value_t = 600)]
    lifetime: u32,

    /// Control-channel keepalive & permission refresh interval in seconds
    #[arg(long = "keepalive", default_value_t = 45)]
    keepalive: u64,

    /// Override TLS SNI hostname for `turns://` connections
    #[arg(long = "tls-sni", env = "TURN_TLS_SNI")]
    tls_sni: Option<String>,

    /// Skip TLS server certificate verification (development / self-signed certs only)
    #[arg(short = 'k', long = "insecure")]
    insecure: bool,

    /// Allow forwarding to a non-loopback local target IP
    #[arg(long = "allow-non-loopback-local")]
    allow_non_loopback_local: bool,

    /// Print a single machine-readable JSON line to stdout once allocated
    #[arg(short = 'j', long = "json")]
    json: bool,
}

#[derive(Debug, Serialize)]
struct ReadyEvent<'a> {
    relay_addr: String,
    relay_ip: String,
    relay_port: u16,
    local_addr: String,
    turn_server: &'a str,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "turnfwd=info".into()),
        )
        .init();

    let cli = Cli::parse();

    let local_raw = cli
        .local_pos
        .as_deref()
        .or(cli.local_flag.as_deref())
        .context("missing local target: pass <PORT_OR_ADDR> positionally or via --local")?;
    let local_addr = parse_local_target(local_raw, cli.allow_non_loopback_local)?;

    let server = TurnServerUri::parse(&cli.turn, cli.tls_sni.as_deref())?;
    let auth = resolve_cli_auth(cli.secret, cli.username, cli.password)?;

    let family = if cli.ipv6 {
        AddressFamily::IPV6
    } else {
        AddressFamily::IPV4
    };

    let allowed_peers = if cli.no_default_peer {
        Vec::new()
    } else if !cli.allow_peers.is_empty() {
        cli.allow_peers
    } else if cli.ipv6 {
        vec![IpAddr::V6(Ipv6Addr::LOCALHOST)]
    } else {
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]
    };

    let cfg = ForwarderConfig {
        server,
        auth,
        local_addr,
        allow_non_loopback_local: cli.allow_non_loopback_local,
        address_family: family,
        allowed_peers,
        lifetime_secs: cli.lifetime,
        keepalive_interval: Duration::from_secs(cli.keepalive),
        insecure_skip_tls_verify: cli.insecure,
        request_timeout: Duration::from_secs(10),
    };

    let mut forwarder = TurnForwarder::start(cfg).await?;
    let relay_addr = forwarder.relay_addr();

    tracing::info!(
        turn_server = %forwarder.server_uri(),
        %relay_addr,
        %local_addr,
        "RFC 6062 TURN-TCP forwarding active (Ctrl+C to stop)"
    );

    {
        let mut stdout = std::io::stdout().lock();
        if cli.json {
            let payload = ReadyEvent {
                relay_addr: relay_addr.to_string(),
                relay_ip: relay_addr.ip().to_string(),
                relay_port: relay_addr.port(),
                local_addr: local_addr.to_string(),
                turn_server: forwarder.server_uri(),
            };
            serde_json::to_writer(&mut stdout, &payload)?;
            writeln!(stdout)?;
        } else {
            writeln!(stdout, "{relay_addr} -> {local_addr}")?;
        }
        stdout.flush()?;
    }

    tokio::select! {
        _ = wait_for_shutdown_signal() => {
            tracing::info!(%relay_addr, "shutting down and releasing TURN allocation");
            forwarder.shutdown().await;
            Ok(())
        }
        _ = forwarder.closed() => {
            bail!("TURN control connection closed unexpectedly");
        }
    }
}

fn resolve_cli_auth(
    secret: Option<String>,
    username: Option<String>,
    password: Option<String>,
) -> anyhow::Result<TurnAuth> {
    let secret = secret
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let username = username
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty());
    let password = password.filter(|p| !p.is_empty());

    match (secret, username, password) {
        (Some(sec), user_opt, None) => Ok(TurnAuth::SharedSecret {
            secret: sec,
            identity: user_opt.unwrap_or_else(|| "turnfwd".to_string()),
            ttl_secs: 365 * 86_400,
        }),
        (None, Some(user), Some(pass)) => Ok(TurnAuth::static_credentials(user, pass)),
        (Some(_), _, Some(_)) => {
            bail!("pass either --secret (shared secret) OR --username + --password, not both")
        }
        (None, Some(_), None) => bail!("--username requires --password (or --secret)"),
        (None, None, Some(_)) => bail!("--password requires --username"),
        (None, None, None) => {
            bail!("missing TURN credentials: pass --secret <SECRET> (env TURN_SECRET) or --username + --password")
        }
    }
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut sigterm) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = sigterm.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}
