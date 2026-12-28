# `turnfwd`

[![Crates.io](https://img.shields.io/crates/v/turnfwd.svg)](https://crates.io/crates/turnfwd)
[![Docs.rs](https://docs.rs/turnfwd/badge.svg)](https://docs.rs/turnfwd)
[![CI](https://github.com/hilookas/turnfwd/actions/workflows/ci.yml/badge.svg)](https://github.com/hilookas/turnfwd/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

**`turnfwd`** exposes local TCP ports through standard **IETF RFC 5766 / RFC 6062 TURN & TURNS** servers (such as [`coturn`](https://github.com/coturn/coturn)) — similar to `ssh -R` or `bore local`, speaking 100% standard `turn://` / `turns://` protocols with zero custom server software required.

---

## Features

- **Standard RFC 6062 TURN-TCP**: Works directly against stock `coturn` (`Allocate` with `REQUESTED-TRANSPORT=TCP`, `CreatePermission`, `Refresh`, `ConnectionAttempt`, and `ConnectionBind`).
- **First-class `turns://` (TLS over TCP)**: Pure-Rust TLS (`rustls` + `ring`, no OpenSSL runtime dependency), loading both OS trust anchors and embedded Mozilla roots.
- **Flexible Authentication**:
  - Shared-secret mode (`--secret` / `TURN_SECRET`, `draft-uberti-behave-turn-rest-00` HMAC-SHA1 — matches `coturn`'s `use-auth-secret` / `static-auth-secret`);
  - Static long-term credentials (`--username` + `--password`, RFC 5389).
- **Script-Friendly**: Logs go to `stderr`; `--json` prints a single machine-readable JSON line (`relay_addr`, `relay_port`, ...) to `stdout` as soon as the relay port is ready.
- **Graceful Teardown**: Sends `Refresh(LIFETIME=0)` on `SIGINT` / `SIGTERM` so the TURN relay port is freed immediately.

---

## Installation

### From `crates.io`

```bash
cargo install turnfwd
```

### Prebuilt 64-bit Binaries

Download standalone 64-bit archives for Linux (`x86_64` static `musl`, `x86_64` `gnu`, `aarch64` `musl`), macOS (`x86_64`, `aarch64`), and Windows (`x86_64`) from [**GitHub Releases**](https://github.com/hilookas/turnfwd/releases).

---

## Quick Start

### 1. Forward a local port via `turns://` (Shared Secret)

```bash
export TURN_SECRET="your-coturn-static-auth-secret"
turnfwd 8080 --turn turns://turn.example.com:5349
# Output:
# 127.0.0.1:50123 -> 127.0.0.1:8080
```

### 2. Forward with Static Username & Password + JSON Output (for Shell Scripts)

```bash
turnfwd 127.0.0.1:3000 \
  --turn turns://turn.example.com:5349 \
  --username alice \
  --password s3cr3t \
  --json
```

`stdout` emits a single line once allocated:

```json
{"relay_addr":"127.0.0.1:50123","relay_ip":"127.0.0.1","relay_port":50123,"local_addr":"127.0.0.1:3000","turn_server":"turns://turn.example.com:5349"}
```

---

## CLI Options

```text
Usage: turnfwd [OPTIONS] --turn <URI> [LOCAL]

Arguments:
  [LOCAL]  Local TCP port or `IP:PORT` to expose (e.g. `8080` or `127.0.0.1:8080`)

Options:
  -l, --local <ADDR_OR_PORT>      Local TCP port or `IP:PORT` to expose [env: TURN_LOCAL=]
  -t, --turn <URI>                TURN / TURNS server URI (`turns://host:5349` or `turn://host:3478`) [env: TURN_URL=]
  -s, --secret <SECRET>           Shared TURN secret (`coturn` `static-auth-secret`) [env: TURN_SECRET=] [aliases: token]
  -u, --username <USERNAME>       Static TURN username (or user tag when combined with `--secret`) [env: TURN_USERNAME=]
  -p, --password <PASSWORD>       Static TURN password [env: TURN_PASSWORD=]
      --allow-peer <IP>           Peer IP(s) authorized via RFC 5766 `CreatePermission` (defaults to `127.0.0.1`)
      --no-default-peer           Do not send `CreatePermission` (e.g. when `coturn` uses `server-relay` only)
      --ipv6                      Request an IPv6 relay allocation instead of IPv4
      --lifetime <LIFETIME>       Requested TURN allocation lifetime in seconds [default: 600]
      --keepalive <KEEPALIVE>     Control-channel keepalive & permission refresh interval in seconds [default: 45]
      --tls-sni <TLS_SNI>         Override TLS SNI hostname for `turns://` [env: TURN_TLS_SNI=]
  -k, --insecure                  Skip TLS server certificate verification (dev / self-signed certs only)
      --allow-non-loopback-local  Allow forwarding to a non-loopback local target IP
  -j, --json                      Print a single machine-readable JSON line to stdout once allocated
  -h, --help                      Print help
  -V, --version                   Print version
```

---

## Minimal `coturn` Server Setup (Optional Co-located Reverse Proxy)

To expose local HTTP / WebSocket / TCP services publicly with wildcard TLS (`https://p<port>.example.com`) using stock `coturn` + Nginx/Caddy:

```ini
# /etc/turnserver.conf
listening-port=3478
tls-listening-port=5349
relay-ip=127.0.0.1
min-port=50000
max-port=50999

allow-loopback-peers
no-udp-relay
allowed-peer-ip=127.0.0.1
denied-peer-ip=0.0.0.0-255.255.255.255
denied-peer-ip=::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff

fingerprint
use-auth-secret
static-auth-secret=CHANGE_ME_TO_A_RANDOM_SECRET
realm=turn.example.com

cert=/etc/letsencrypt/live/turn.example.com/fullchain.pem
pkey=/etc/letsencrypt/live/turn.example.com/privkey.pem
no-cli
```

---

## Rust Library Usage

`turnfwd` can also be embedded directly as an async Rust library:

```rust,no_run
use turnfwd::{ForwarderConfig, TurnAuth, TurnForwarder, TurnServerUri};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let server = TurnServerUri::parse("turns://turn.example.com:5349", None)?;
    let auth = TurnAuth::shared_secret("your-static-secret");
    let local_addr = "127.0.0.1:8080".parse()?;

    let forwarder = TurnForwarder::start(ForwarderConfig::new(server, auth, local_addr)).await?;
    println!("Allocated relay: {}", forwarder.relay_addr());

    tokio::signal::ctrl_c().await?;
    forwarder.shutdown().await;
    Ok(())
}
```

---

## License

Licensed under either of

- Apache License, Version 2.0 ([`LICENSE-APACHE`](LICENSE-APACHE) or <http://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([`LICENSE-MIT`](LICENSE-MIT) or <http://opensource.org/licenses/MIT>)

at your option.
