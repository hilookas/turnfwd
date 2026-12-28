use std::net::{IpAddr, Ipv4Addr};
use std::sync::{
    atomic::{AtomicBool, AtomicU32, Ordering},
    Arc,
};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use turn_types::attribute::{ConnectionId, Lifetime, XorPeerAddress, XorRelayedAddress};
use turn_types::message::{
    ALLOCATE, CONNECTION_ATTEMPT, CONNECTION_BIND, CREATE_PERMISSION, REFRESH,
};
use turn_types::stun::attribute::{ErrorCode, Nonce, Realm};
use turn_types::stun::message::{
    IntegrityAlgorithm, LongTermKeyCredentials, Message, MessageHeader,
    MessageIntegrityCredentials, MessageWrite, MessageWriteExt, MessageWriteVec,
};
use turnfwd::{ForwarderConfig, TurnAuth, TurnForwarder, TurnServerUri};

async fn read_stun_frame(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut hdr = [0u8; MessageHeader::LENGTH];
    stream.read_exact(&mut hdr).await?;
    let parsed_hdr = MessageHeader::from_bytes(&hdr)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    let mut full = vec![0u8; MessageHeader::LENGTH + usize::from(parsed_hdr.data_length())];
    full[..MessageHeader::LENGTH].copy_from_slice(&hdr);
    if parsed_hdr.data_length() > 0 {
        stream
            .read_exact(&mut full[MessageHeader::LENGTH..])
            .await?;
    }
    Ok(full)
}

#[tokio::test]
async fn end_to_end_rfc6062_tcp_forwarding_and_deallocation() {
    // 1. Start a local TCP echo/HTTP-like backend service
    let local_backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local_addr = local_backend.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = local_backend.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let mut reply = b"ACK:".to_vec();
                    reply.extend_from_slice(&buf[..n]);
                    if sock.write_all(&reply).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    // 2. Start a minimal compliant RFC 5766 / RFC 6062 TURN-TCP server
    let turn_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let turn_addr = turn_listener.local_addr().unwrap();

    let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay_listener.local_addr().unwrap();

    let pending_peers: Arc<Mutex<std::collections::HashMap<u32, TcpStream>>> =
        Arc::new(Mutex::new(std::collections::HashMap::new()));
    let next_cid = Arc::new(AtomicU32::new(100));
    let saw_zero_lifetime_refresh = Arc::new(AtomicBool::new(false));
    let saw_permission = Arc::new(AtomicBool::new(false));

    let creds: MessageIntegrityCredentials = LongTermKeyCredentials::new(
        "testuser".to_string(),
        "testpass".to_string(),
        "turn.example.test".to_string(),
    )
    .into();

    let pending_for_turn = pending_peers.clone();
    let cid_for_turn = next_cid.clone();
    let zero_refresh_flag = saw_zero_lifetime_refresh.clone();
    let perm_flag = saw_permission.clone();

    tokio::spawn(async move {
        let mut relay_opt = Some(relay_listener);
        while let Ok((mut stream, _)) = turn_listener.accept().await {
            let creds = creds.clone();
            let pending = pending_for_turn.clone();
            let zero_flag = zero_refresh_flag.clone();
            let p_flag = perm_flag.clone();

            // First frame determines whether this is the control stream (ALLOCATE) or data stream (CONNECTION_BIND)
            let first_raw = match read_stun_frame(&mut stream).await {
                Ok(r) => r,
                Err(_) => continue,
            };
            let first_msg = Message::from_bytes(&first_raw).unwrap();

            if first_msg.has_method(ALLOCATE) {
                // Unauthenticated Allocate -> reply 401 with REALM + NONCE
                let mut err = Message::builder_error(&first_msg, MessageWriteVec::new());
                err.add_attribute(&ErrorCode::new(401, "Unauthorized").unwrap())
                    .unwrap();
                err.add_attribute(&Realm::new("turn.example.test").unwrap())
                    .unwrap();
                err.add_attribute(&Nonce::new("nonce-1").unwrap()).unwrap();
                err.add_fingerprint().unwrap();
                stream.write_all(&err.finish()).await.unwrap();

                let relay_listener = relay_opt.take().expect("single control allocation");
                let cid_counter = cid_for_turn.clone();

                tokio::spawn(async move {
                    let (ctrl_r, ctrl_w) = stream.into_split();
                    let ctrl_w = Arc::new(Mutex::new(ctrl_w));
                    let mut ctrl_r = ctrl_r;

                    // Spawn relay listener forwarding ConnectionAttempt indications over control channel
                    let ctrl_w_attempt = ctrl_w.clone();
                    let pending_attempt = pending.clone();
                    tokio::spawn(async move {
                        while let Ok((peer_sock, peer_addr)) = relay_listener.accept().await {
                            let cid = cid_counter.fetch_add(1, Ordering::Relaxed);
                            pending_attempt.lock().await.insert(cid, peer_sock);

                            let mut ind = Message::builder_indication(
                                CONNECTION_ATTEMPT,
                                MessageWriteVec::new(),
                            );
                            let tx = ind.transaction_id();
                            ind.add_attribute(&ConnectionId::new(cid)).unwrap();
                            ind.add_attribute(&XorPeerAddress::new(peer_addr, tx))
                                .unwrap();
                            ind.add_fingerprint().unwrap();
                            let bytes = ind.finish();
                            let mut w = ctrl_w_attempt.lock().await;
                            let _ = w.write_all(&bytes).await;
                        }
                    });

                    // Handle authenticated Allocate, CreatePermission, and Refresh on control stream
                    loop {
                        let mut hdr = [0u8; MessageHeader::LENGTH];
                        if ctrl_r.read_exact(&mut hdr).await.is_err() {
                            break;
                        }
                        let ph = MessageHeader::from_bytes(&hdr).unwrap();
                        let mut raw =
                            vec![0u8; MessageHeader::LENGTH + usize::from(ph.data_length())];
                        raw[..MessageHeader::LENGTH].copy_from_slice(&hdr);
                        if ph.data_length() > 0
                            && ctrl_r
                                .read_exact(&mut raw[MessageHeader::LENGTH..])
                                .await
                                .is_err()
                        {
                            break;
                        }
                        let msg = Message::from_bytes(&raw).unwrap();
                        msg.validate_integrity(&creds).expect("valid HMAC-SHA1");

                        if msg.has_method(ALLOCATE) {
                            let mut ok = Message::builder_success(&msg, MessageWriteVec::new());
                            let tx = ok.transaction_id();
                            ok.add_attribute(&XorRelayedAddress::new(relay_addr, tx))
                                .unwrap();
                            ok.add_attribute(&Lifetime::new(600)).unwrap();
                            ok.add_message_integrity(&creds, IntegrityAlgorithm::Sha1)
                                .unwrap();
                            ok.add_fingerprint().unwrap();
                            ctrl_w.lock().await.write_all(&ok.finish()).await.unwrap();
                        } else if msg.has_method(CREATE_PERMISSION) {
                            p_flag.store(true, Ordering::SeqCst);
                            let mut ok = Message::builder_success(&msg, MessageWriteVec::new());
                            ok.add_message_integrity(&creds, IntegrityAlgorithm::Sha1)
                                .unwrap();
                            ok.add_fingerprint().unwrap();
                            ctrl_w.lock().await.write_all(&ok.finish()).await.unwrap();
                        } else if msg.has_method(REFRESH) {
                            let lt = msg
                                .attribute::<Lifetime>()
                                .map(|l| l.seconds())
                                .unwrap_or(600);
                            if lt == 0 {
                                zero_flag.store(true, Ordering::SeqCst);
                            }
                            let mut ok = Message::builder_success(&msg, MessageWriteVec::new());
                            ok.add_attribute(&Lifetime::new(lt)).unwrap();
                            ok.add_message_integrity(&creds, IntegrityAlgorithm::Sha1)
                                .unwrap();
                            ok.add_fingerprint().unwrap();
                            let _ = ctrl_w.lock().await.write_all(&ok.finish()).await;
                            if lt == 0 {
                                break;
                            }
                        }
                    }
                });
            } else if first_msg.has_method(CONNECTION_BIND) {
                first_msg
                    .validate_integrity(&creds)
                    .expect("valid ConnectionBind integrity");
                let cid = first_msg.attribute::<ConnectionId>().unwrap().id();
                let mut peer_sock = pending
                    .lock()
                    .await
                    .remove(&cid)
                    .expect("matching pending peer connection");

                let mut ok = Message::builder_success(&first_msg, MessageWriteVec::new());
                ok.add_message_integrity(&creds, IntegrityAlgorithm::Sha1)
                    .unwrap();
                ok.add_fingerprint().unwrap();
                let resp = ok.finish();

                tokio::spawn(async move {
                    stream.write_all(&resp).await.unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut peer_sock).await;
                });
            }
        }
    });

    // 3. Start TurnForwarder against our mock TURN server
    let server_uri = TurnServerUri::parse(&format!("turn://{turn_addr}"), None).unwrap();
    let auth = TurnAuth::static_credentials("testuser", "testpass");
    let mut cfg = ForwarderConfig::new(server_uri, auth, local_addr);
    cfg.allowed_peers = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
    cfg.keepalive_interval = Duration::from_secs(30);

    let forwarder = TurnForwarder::start(cfg).await.unwrap();
    assert_eq!(forwarder.relay_addr(), relay_addr);
    assert!(saw_permission.load(Ordering::SeqCst));

    // 4. Test two concurrent external TCP clients connecting to the TURN relay port
    let mut tasks = Vec::new();
    for i in 0..2 {
        tasks.push(tokio::spawn(async move {
            let mut ext = TcpStream::connect(relay_addr).await.unwrap();
            let payload = format!("hello-over-rfc6062-{i}");
            ext.write_all(payload.as_bytes()).await.unwrap();
            let mut resp = vec![0u8; 4 + payload.len()];
            ext.read_exact(&mut resp).await.unwrap();
            assert_eq!(resp, format!("ACK:{payload}").as_bytes());
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }

    // 5. Graceful shutdown should emit Refresh(LIFETIME=0)
    forwarder.shutdown().await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(saw_zero_lifetime_refresh.load(Ordering::SeqCst));
}
