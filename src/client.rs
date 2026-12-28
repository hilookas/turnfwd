use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio_rustls::TlsConnector;
use turn_types::attribute::{
    ConnectionId, Lifetime, RequestedAddressFamily, RequestedTransport, XorPeerAddress,
    XorRelayedAddress,
};
use turn_types::message::{
    ALLOCATE, CONNECTION_ATTEMPT, CONNECTION_BIND, CREATE_PERMISSION, REFRESH,
};
use turn_types::stun::attribute::{ErrorCode, Nonce, Realm, Username};
use turn_types::stun::message::{
    IntegrityAlgorithm, LongTermKeyCredentials, Message, MessageClass, MessageHeader,
    MessageIntegrityCredentials, MessageWrite, MessageWriteExt, MessageWriteVec, Method,
    TransactionId,
};
pub use turn_types::AddressFamily;

use crate::auth::TurnAuth;
use crate::error::{Result, TurnFwdError};
use crate::tls::{build_tls_connector, parse_server_name, TurnStream};
use crate::uri::TurnServerUri;

/// Configuration for [`TurnForwarder`].
#[derive(Debug, Clone)]
pub struct ForwarderConfig {
    /// Target `turn:` or `turns:` server URI.
    pub server: TurnServerUri,
    /// Authentication strategy (static RFC 5389 credentials or shared REST secret).
    pub auth: TurnAuth,
    /// Local TCP socket address to forward inbound relayed connections to.
    pub local_addr: SocketAddr,
    /// Allow `local_addr` to be a non-loopback IP address (default: `false`).
    pub allow_non_loopback_local: bool,
    /// Requested relay address family on the TURN server (`IPV4` by default).
    pub address_family: AddressFamily,
    /// Peer IP addresses to authorize via RFC 5766 `CreatePermission` (defaults to `127.0.0.1` / `::1`).
    /// Leave empty when using `coturn`'s `server-relay` extension without peer permissions.
    pub allowed_peers: Vec<IpAddr>,
    /// Requested TURN allocation lifetime in seconds (default: `600`).
    pub lifetime_secs: u32,
    /// Control-channel `Refresh` / `CreatePermission` keepalive interval (default: `45s`).
    pub keepalive_interval: Duration,
    /// Skip TLS server certificate verification for `turns:` (for self-signed dev servers only).
    pub insecure_skip_tls_verify: bool,
    /// Per-request STUN control/bind response timeout (default: `10s`).
    pub request_timeout: Duration,
}

impl ForwarderConfig {
    /// Create a new [`ForwarderConfig`] with sensible defaults for forwarding to `local_addr`.
    pub fn new(server: TurnServerUri, auth: TurnAuth, local_addr: SocketAddr) -> Self {
        Self {
            server,
            auth,
            local_addr,
            allow_non_loopback_local: false,
            address_family: AddressFamily::IPV4,
            allowed_peers: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            lifetime_secs: 600,
            keepalive_interval: Duration::from_secs(45),
            insecure_skip_tls_verify: false,
            request_timeout: Duration::from_secs(10),
        }
    }

    /// Switch requested relay address family (`IPV4` or `IPV6`), updating default loopback peer if untouched.
    pub fn with_address_family(mut self, family: AddressFamily) -> Self {
        if self.allowed_peers == [IpAddr::V4(Ipv4Addr::LOCALHOST)] && family == AddressFamily::IPV6
        {
            self.allowed_peers = vec![IpAddr::V6(Ipv6Addr::LOCALHOST)];
        }
        self.address_family = family;
        self
    }
}

#[derive(Debug, Clone)]
struct StunSessionAuth {
    username: String,
    password: String,
    realm: String,
    nonce: String,
}

/// Active RFC 6062 TURN / TURNS TCP port-forwarding session.
#[derive(Debug)]
pub struct TurnForwarder {
    relay_addr: SocketAddr,
    local_addr: SocketAddr,
    server_uri: String,
    stop_tx: watch::Sender<bool>,
    closed_rx: watch::Receiver<bool>,
    task_handle: tokio::task::JoinHandle<()>,
}

impl TurnForwarder {
    /// Connect to the TURN/TURNS server, allocate a TCP relay port (RFC 6062),
    /// install any configured `CreatePermission` entries, and start forwarding
    /// inbound peer connections to `cfg.local_addr`.
    pub async fn start(cfg: ForwarderConfig) -> Result<Self> {
        if !cfg.allow_non_loopback_local && !cfg.local_addr.ip().is_loopback() {
            return Err(TurnFwdError::NonLoopbackLocalTarget(cfg.local_addr));
        }

        let creds = cfg.auth.resolve()?;
        let tls_connector = if cfg.server.use_tls {
            Some(build_tls_connector(cfg.insecure_skip_tls_verify)?)
        } else {
            None
        };

        let mut ctrl_stream = open_turn_stream(&cfg.server, tls_connector.as_ref()).await?;
        let mut pending_attempts: Vec<(u32, Option<SocketAddr>)> = Vec::new();

        // Step 1: RFC 5766 + RFC 6062 unauthenticated Allocate(TCP) -> expect 401 Challenge
        let (unauth_tx, unauth_pkt) = encode_allocate_request(&cfg, None)?;
        ctrl_stream.write_all(&unauth_pkt).await?;
        ctrl_stream.flush().await?;

        let first_raw = read_response_for_tx(
            &mut ctrl_stream,
            unauth_tx,
            cfg.request_timeout,
            "Allocate",
            &mut pending_attempts,
        )
        .await?;
        let first_msg = parse_stun_message(&first_raw)?;

        let (relay_addr, session_auth) = if first_msg.has_class(MessageClass::Success) {
            let relay = extract_relayed_addr(&first_msg)?;
            let st = StunSessionAuth {
                username: creds.username().to_string(),
                password: creds.password().to_string(),
                realm: String::new(),
                nonce: String::new(),
            };
            (relay, st)
        } else if first_msg.has_class(MessageClass::Error) {
            let (code, reason) = extract_error(&first_msg);
            if code != 401 {
                return Err(TurnFwdError::ServerRejected {
                    method: "Allocate",
                    code,
                    reason,
                });
            }
            let (realm, nonce) = extract_realm_and_nonce(&first_msg).ok_or_else(|| {
                TurnFwdError::Protocol("TURN 401 challenge missing REALM or NONCE".into())
            })?;
            let st = StunSessionAuth {
                username: creds.username().to_string(),
                password: creds.password().to_string(),
                realm,
                nonce,
            };

            let (auth_tx, auth_pkt) = encode_allocate_request(&cfg, Some(&st))?;
            ctrl_stream.write_all(&auth_pkt).await?;
            ctrl_stream.flush().await?;

            let second_raw = read_response_for_tx(
                &mut ctrl_stream,
                auth_tx,
                cfg.request_timeout,
                "Allocate",
                &mut pending_attempts,
            )
            .await?;
            let second_msg = parse_stun_message(&second_raw)?;
            if !second_msg.has_class(MessageClass::Success) {
                let (c2, r2) = extract_error(&second_msg);
                return Err(TurnFwdError::ServerRejected {
                    method: "Allocate",
                    code: c2,
                    reason: r2,
                });
            }
            (extract_relayed_addr(&second_msg)?, st)
        } else {
            return Err(TurnFwdError::Protocol(format!(
                "unexpected STUN message class in Allocate response: {:?}",
                first_msg.get_type()
            )));
        };

        let shared_auth = Arc::new(RwLock::new(session_auth));

        // Step 2: Install RFC 5766 CreatePermission for allowed peer IPs (if any)
        if !cfg.allowed_peers.is_empty() {
            send_create_permissions(
                &mut ctrl_stream,
                &shared_auth,
                &cfg.allowed_peers,
                cfg.request_timeout,
                &mut pending_attempts,
            )
            .await?;
        }

        let (stop_tx, mut stop_rx) = watch::channel(false);
        let (closed_tx, closed_rx) = watch::channel(false);

        let server = cfg.server.clone();
        let server_uri = server.canonical_uri();
        let local_addr = cfg.local_addr;
        let allowed_peers = cfg.allowed_peers.clone();
        let lifetime_secs = cfg.lifetime_secs;
        let keepalive_interval = cfg.keepalive_interval.max(Duration::from_secs(5));
        let request_timeout = cfg.request_timeout;

        for (cid, peer) in pending_attempts {
            spawn_connection_bind_bridge(
                server.clone(),
                tls_connector.clone(),
                shared_auth.clone(),
                local_addr,
                request_timeout,
                cid,
                peer,
            );
        }

        let loop_auth = shared_auth;
        let task_handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(keepalive_interval);
            ticker.tick().await; // consume initial immediate tick

            loop {
                tokio::select! {
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            // Best-effort RFC 5766 Refresh(LIFETIME=0) to immediately release relay port
                            let auth_snap = loop_auth.read().unwrap().clone();
                            if let Ok((_tx, dealloc_pkt)) = encode_refresh_request(0, &auth_snap) {
                                let _ = ctrl_stream.write_all(&dealloc_pkt).await;
                                let _ = ctrl_stream.flush().await;
                            }
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        let mut queued = Vec::new();
                        if let Err(err) = refresh_allocation_and_permissions(
                            &mut ctrl_stream,
                            &loop_auth,
                            lifetime_secs,
                            &allowed_peers,
                            request_timeout,
                            &mut queued,
                        ).await {
                            tracing::warn!(%relay_addr, error = %err, "TURN keepalive refresh failed; closing tunnel");
                            break;
                        }
                        for (cid, peer) in queued {
                            spawn_connection_bind_bridge(
                                server.clone(),
                                tls_connector.clone(),
                                loop_auth.clone(),
                                local_addr,
                                request_timeout,
                                cid,
                                peer,
                            );
                        }
                    }
                    frame_res = read_exact_stun_frame(&mut ctrl_stream) => {
                        match frame_res {
                            Ok(raw) => {
                                if let Ok(msg) = Message::from_bytes(&raw) {
                                    if let Some((cid, peer)) = extract_connection_attempt(&msg) {
                                        spawn_connection_bind_bridge(
                                            server.clone(),
                                            tls_connector.clone(),
                                            loop_auth.clone(),
                                            local_addr,
                                            request_timeout,
                                            cid,
                                            peer,
                                        );
                                    }
                                }
                            }
                            Err(err) => {
                                tracing::warn!(%relay_addr, error = %err, "TURN control connection closed");
                                break;
                            }
                        }
                    }
                }
            }
            let _ = closed_tx.send(true);
        });

        Ok(Self {
            relay_addr,
            local_addr,
            server_uri,
            stop_tx,
            closed_rx,
            task_handle,
        })
    }

    /// Relayed `IP:port` allocated on the TURN server (`XOR-RELAYED-ADDRESS`).
    pub fn relay_addr(&self) -> SocketAddr {
        self.relay_addr
    }

    /// Relayed TCP port allocated on the TURN server.
    pub fn relay_port(&self) -> u16 {
        self.relay_addr.port()
    }

    /// Local TCP target address receiving forwarded streams.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Canonical TURN server URI (`turns://host:port` or `turn://host:port`).
    pub fn server_uri(&self) -> &str {
        &self.server_uri
    }

    /// Wait until the underlying TURN control connection closes unexpectedly.
    pub async fn closed(&mut self) {
        while !*self.closed_rx.borrow_and_update() {
            if self.closed_rx.changed().await.is_err() {
                break;
            }
        }
    }

    /// Gracefully release the TURN allocation (`Refresh` with `LIFETIME=0`) and stop background tasks.
    pub async fn shutdown(self) {
        let _ = self.stop_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), self.task_handle).await;
    }
}

async fn open_turn_stream(
    server: &TurnServerUri,
    tls_connector: Option<&TlsConnector>,
) -> Result<TurnStream> {
    let tcp = tokio::time::timeout(
        Duration::from_secs(10),
        TcpStream::connect(server.connect_target()),
    )
    .await
    .map_err(|_| TurnFwdError::Timeout("TCP connect"))??;
    let _ = tcp.set_nodelay(true);

    if let Some(connector) = tls_connector {
        let sni = parse_server_name(&server.tls_sni)?;
        let tls = tokio::time::timeout(Duration::from_secs(10), connector.connect(sni, tcp))
            .await
            .map_err(|_| TurnFwdError::Timeout("TLS handshake"))?
            .map_err(|e| TurnFwdError::Tls(format!("TLS handshake failed: {e}")))?;
        Ok(TurnStream::Tls(Box::new(tls)))
    } else {
        Ok(TurnStream::Plain(tcp))
    }
}

fn sign_and_finish(
    mut builder: MessageWriteVec,
    auth: Option<&StunSessionAuth>,
) -> Result<(TransactionId, Vec<u8>)> {
    let tx_id = builder.transaction_id();
    if let Some(a) = auth {
        if !a.realm.is_empty() {
            let username = Username::new(&a.username)
                .map_err(|e| TurnFwdError::Protocol(format!("invalid STUN USERNAME: {e}")))?;
            let realm = Realm::new(&a.realm)
                .map_err(|e| TurnFwdError::Protocol(format!("invalid STUN REALM: {e}")))?;
            let nonce = Nonce::new(&a.nonce)
                .map_err(|e| TurnFwdError::Protocol(format!("invalid STUN NONCE: {e}")))?;
            builder
                .add_attribute(&username)
                .map_err(|e| TurnFwdError::Protocol(e.to_string()))?;
            builder
                .add_attribute(&realm)
                .map_err(|e| TurnFwdError::Protocol(e.to_string()))?;
            builder
                .add_attribute(&nonce)
                .map_err(|e| TurnFwdError::Protocol(e.to_string()))?;

            let creds: MessageIntegrityCredentials = LongTermKeyCredentials::new(
                a.username.clone(),
                a.password.clone(),
                a.realm.clone(),
            )
            .into();
            builder
                .add_message_integrity(&creds, IntegrityAlgorithm::Sha1)
                .map_err(|e| TurnFwdError::Protocol(format!("MESSAGE-INTEGRITY failed: {e}")))?;
        }
    }
    builder
        .add_fingerprint()
        .map_err(|e| TurnFwdError::Protocol(format!("FINGERPRINT failed: {e}")))?;
    Ok((tx_id, builder.finish()))
}

fn encode_allocate_request(
    cfg: &ForwarderConfig,
    auth: Option<&StunSessionAuth>,
) -> Result<(TransactionId, Vec<u8>)> {
    let mut builder = Message::builder_request(ALLOCATE, MessageWriteVec::new());
    builder
        .add_attribute(&RequestedTransport::new(RequestedTransport::TCP))
        .map_err(|e| TurnFwdError::Protocol(e.to_string()))?;
    builder
        .add_attribute(&RequestedAddressFamily::new(cfg.address_family))
        .map_err(|e| TurnFwdError::Protocol(e.to_string()))?;
    builder
        .add_attribute(&Lifetime::new(cfg.lifetime_secs))
        .map_err(|e| TurnFwdError::Protocol(e.to_string()))?;
    sign_and_finish(builder, auth)
}

fn encode_refresh_request(
    lifetime_secs: u32,
    auth: &StunSessionAuth,
) -> Result<(TransactionId, Vec<u8>)> {
    let mut builder = Message::builder_request(REFRESH, MessageWriteVec::new());
    builder
        .add_attribute(&Lifetime::new(lifetime_secs))
        .map_err(|e| TurnFwdError::Protocol(e.to_string()))?;
    sign_and_finish(builder, Some(auth))
}

fn encode_create_permission_request(
    peers: &[IpAddr],
    auth: &StunSessionAuth,
) -> Result<(TransactionId, Vec<u8>)> {
    let mut builder = Message::builder_request(CREATE_PERMISSION, MessageWriteVec::new());
    let tx_id = builder.transaction_id();
    for &ip in peers {
        let attr = XorPeerAddress::new(SocketAddr::new(ip, 0), tx_id);
        builder
            .add_attribute(&attr)
            .map_err(|e| TurnFwdError::Protocol(e.to_string()))?;
    }
    sign_and_finish(builder, Some(auth))
}

fn encode_connection_bind_request(
    connection_id: u32,
    auth: &StunSessionAuth,
) -> Result<(TransactionId, Vec<u8>)> {
    let mut builder = Message::builder_request(CONNECTION_BIND, MessageWriteVec::new());
    builder
        .add_attribute(&ConnectionId::new(connection_id))
        .map_err(|e| TurnFwdError::Protocol(e.to_string()))?;
    sign_and_finish(builder, Some(auth))
}

/// Read a single complete STUN message from a stream without consuming any bytes past the end
/// of the STUN payload (essential on RFC 6062 data streams after `ConnectionBind`).
async fn read_exact_stun_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>> {
    let mut hdr_buf = [0u8; MessageHeader::LENGTH];
    reader.read_exact(&mut hdr_buf).await?;
    let hdr = MessageHeader::from_bytes(&hdr_buf)
        .map_err(|e| TurnFwdError::Protocol(format!("invalid STUN header: {e}")))?;
    let body_len = usize::from(hdr.data_length());
    let mut frame = Vec::with_capacity(MessageHeader::LENGTH + body_len);
    frame.extend_from_slice(&hdr_buf);
    if body_len > 0 {
        frame.resize(MessageHeader::LENGTH + body_len, 0);
        reader
            .read_exact(&mut frame[MessageHeader::LENGTH..])
            .await?;
    }
    Ok(frame)
}

fn parse_stun_message(raw: &[u8]) -> Result<Message<'_>> {
    Message::from_bytes(raw)
        .map_err(|e| TurnFwdError::Protocol(format!("malformed STUN message: {e}")))
}

fn extract_connection_attempt(msg: &Message<'_>) -> Option<(u32, Option<SocketAddr>)> {
    // RFC 6062 §4.4 specifies ConnectionAttempt as an Indication (0x001c); also tolerate Request (0x000c).
    if (msg.has_class(MessageClass::Indication) || msg.has_class(MessageClass::Request))
        && msg.has_method(CONNECTION_ATTEMPT)
    {
        let cid = msg.attribute::<ConnectionId>().ok()?.id();
        let peer = msg
            .attribute::<XorPeerAddress>()
            .ok()
            .map(|p| p.addr(msg.transaction_id()));
        return Some((cid, peer));
    }
    None
}

async fn read_response_for_tx(
    stream: &mut TurnStream,
    expected_tx: TransactionId,
    timeout: Duration,
    method_label: &'static str,
    pending_attempts: &mut Vec<(u32, Option<SocketAddr>)>,
) -> Result<Vec<u8>> {
    loop {
        let raw = tokio::time::timeout(timeout, read_exact_stun_frame(stream))
            .await
            .map_err(|_| TurnFwdError::Timeout(method_label))??;
        let msg = parse_stun_message(&raw)?;
        if let Some(attempt) = extract_connection_attempt(&msg) {
            pending_attempts.push(attempt);
            continue;
        }
        if msg.transaction_id() == expected_tx {
            return Ok(raw);
        }
    }
}

fn extract_relayed_addr(msg: &Message<'_>) -> Result<SocketAddr> {
    msg.attribute::<XorRelayedAddress>()
        .map(|a| a.addr(msg.transaction_id()))
        .map_err(|e| {
            TurnFwdError::Protocol(format!(
                "Allocate response missing XOR-RELAYED-ADDRESS: {e}"
            ))
        })
}

fn extract_error(msg: &Message<'_>) -> (u16, String) {
    msg.attribute::<ErrorCode>()
        .map(|e| (e.code(), e.reason().to_string()))
        .unwrap_or_else(|_| (0, "unknown error".to_string()))
}

fn extract_realm_and_nonce(msg: &Message<'_>) -> Option<(String, String)> {
    let realm = msg.attribute::<Realm>().ok()?.realm().to_string();
    let nonce = msg.attribute::<Nonce>().ok()?.nonce().to_string();
    Some((realm, nonce))
}

async fn send_authenticated_request<F>(
    stream: &mut TurnStream,
    shared_auth: &Arc<RwLock<StunSessionAuth>>,
    method: Method,
    method_label: &'static str,
    timeout: Duration,
    mut pending_attempts: Option<&mut Vec<(u32, Option<SocketAddr>)>>,
    build_fn: F,
) -> Result<()>
where
    F: Fn(&StunSessionAuth) -> Result<(TransactionId, Vec<u8>)>,
{
    let _ = method;
    let mut local_discard = Vec::new();
    for attempt in 0..2 {
        let auth_snap = shared_auth.read().unwrap().clone();
        let (tx, pkt) = build_fn(&auth_snap)?;
        stream.write_all(&pkt).await?;
        stream.flush().await?;

        let raw = match pending_attempts.as_deref_mut() {
            Some(vec_ref) => {
                read_response_for_tx(stream, tx, timeout, method_label, vec_ref).await?
            }
            None => {
                read_response_for_tx(stream, tx, timeout, method_label, &mut local_discard).await?
            }
        };
        let msg = parse_stun_message(&raw)?;
        if msg.has_class(MessageClass::Success) {
            return Ok(());
        }
        if msg.has_class(MessageClass::Error) {
            let (code, reason) = extract_error(&msg);
            // RFC 5389 §10.2.4: retry once on 438 Stale Nonce (or 401 with fresh nonce)
            if (code == 438 || code == 401) && attempt == 0 {
                if let Some((realm, nonce)) = extract_realm_and_nonce(&msg) {
                    let mut guard = shared_auth.write().unwrap();
                    guard.realm = realm;
                    guard.nonce = nonce;
                    continue;
                }
            }
            return Err(TurnFwdError::ServerRejected {
                method: method_label,
                code,
                reason,
            });
        }
    }
    Err(TurnFwdError::Protocol(format!(
        "{method_label} failed after stale-nonce retry"
    )))
}

async fn send_create_permissions(
    ctrl_stream: &mut TurnStream,
    shared_auth: &Arc<RwLock<StunSessionAuth>>,
    peers: &[IpAddr],
    timeout: Duration,
    pending_attempts: &mut Vec<(u32, Option<SocketAddr>)>,
) -> Result<()> {
    send_authenticated_request(
        ctrl_stream,
        shared_auth,
        CREATE_PERMISSION,
        "CreatePermission",
        timeout,
        Some(pending_attempts),
        |auth| encode_create_permission_request(peers, auth),
    )
    .await
}

async fn refresh_allocation_and_permissions(
    ctrl_stream: &mut TurnStream,
    shared_auth: &Arc<RwLock<StunSessionAuth>>,
    lifetime_secs: u32,
    peers: &[IpAddr],
    timeout: Duration,
    pending_attempts: &mut Vec<(u32, Option<SocketAddr>)>,
) -> Result<()> {
    send_authenticated_request(
        ctrl_stream,
        shared_auth,
        REFRESH,
        "Refresh",
        timeout,
        Some(pending_attempts),
        |auth| encode_refresh_request(lifetime_secs, auth),
    )
    .await?;
    if !peers.is_empty() {
        send_create_permissions(ctrl_stream, shared_auth, peers, timeout, pending_attempts).await?;
    }
    Ok(())
}

fn spawn_connection_bind_bridge(
    server: TurnServerUri,
    tls_connector: Option<TlsConnector>,
    shared_auth: Arc<RwLock<StunSessionAuth>>,
    local_addr: SocketAddr,
    timeout: Duration,
    connection_id: u32,
    peer_addr: Option<SocketAddr>,
) {
    tokio::spawn(async move {
        if let Err(err) = run_connection_bind_bridge(
            &server,
            tls_connector.as_ref(),
            &shared_auth,
            local_addr,
            timeout,
            connection_id,
            peer_addr,
        )
        .await
        {
            tracing::debug!(
                connection_id,
                ?peer_addr,
                error = %err,
                "TURN data connection finished with error"
            );
        }
    });
}

async fn run_connection_bind_bridge(
    server: &TurnServerUri,
    tls_connector: Option<&TlsConnector>,
    shared_auth: &Arc<RwLock<StunSessionAuth>>,
    local_addr: SocketAddr,
    timeout: Duration,
    connection_id: u32,
    peer_addr: Option<SocketAddr>,
) -> Result<()> {
    let mut data_stream = open_turn_stream(server, tls_connector).await?;

    send_authenticated_request(
        &mut data_stream,
        shared_auth,
        CONNECTION_BIND,
        "ConnectionBind",
        timeout,
        None,
        |auth| encode_connection_bind_request(connection_id, auth),
    )
    .await?;

    let mut local_stream =
        tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(local_addr))
            .await
            .map_err(|_| TurnFwdError::Timeout("local TCP connect"))??;
    let _ = local_stream.set_nodelay(true);

    tracing::debug!(
        connection_id,
        ?peer_addr,
        %local_addr,
        "bound RFC 6062 TURN-TCP stream to local target"
    );

    let _ = tokio::io::copy_bidirectional(&mut data_stream, &mut local_stream).await;
    Ok(())
}
