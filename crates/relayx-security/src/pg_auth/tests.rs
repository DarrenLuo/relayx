use super::*;
use crate::auth_ext::{hash_password_with_algo, PasswordHashAlgo};
use crate::scram::{ScramCredential, ScramServerState, ScramStepResult};
use md5::{Digest, Md5};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const PG_SSL_REQUEST_CODE: i32 = 80_877_103;
const PG_TEXT_OID: i32 = 25;

#[derive(Clone, Copy)]
enum MockPgAuthMode {
    Md5,
    ScramSha256,
}

fn mock_pg_md5_password(user: &str, password: &str, salt: [u8; 4]) -> String {
    let mut inner = Vec::with_capacity(password.len() + user.len());
    inner.extend_from_slice(password.as_bytes());
    inner.extend_from_slice(user.as_bytes());
    let first_hex = hex::encode(Md5::digest(&inner));
    let mut outer = Vec::with_capacity(first_hex.len() + 4);
    outer.extend_from_slice(first_hex.as_bytes());
    outer.extend_from_slice(&salt);
    format!("md5{}", hex::encode(Md5::digest(&outer)))
}

fn append_pg_message(buf: &mut Vec<u8>, tag: u8, body: &[u8]) {
    buf.push(tag);
    buf.extend_from_slice(&((4 + body.len()) as u32).to_be_bytes());
    buf.extend_from_slice(body);
}

async fn write_pg_message<W: AsyncWriteExt + Unpin>(
    stream: &mut W,
    tag: u8,
    body: &[u8],
) -> io::Result<()> {
    let mut buf = Vec::with_capacity(5 + body.len());
    append_pg_message(&mut buf, tag, body);
    stream.write_all(&buf).await?;
    stream.flush().await
}

async fn read_pg_message<R: AsyncReadExt + Unpin>(stream: &mut R) -> io::Result<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr).await?;
    let total = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    let body_len = total.saturating_sub(4);
    let mut body = vec![0u8; body_len];
    if body_len > 0 {
        stream.read_exact(&mut body).await?;
    }
    Ok((hdr[0], body))
}

async fn read_startup_packet<R: AsyncReadExt + Unpin>(stream: &mut R) -> io::Result<()> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    let mut startup = vec![0u8; len.saturating_sub(4)];
    stream.read_exact(&mut startup).await?;
    Ok(())
}

async fn auth_mock_pg_md5<S: AsyncReadExt + AsyncWriteExt + Unpin>(stream: &mut S) -> bool {
    let salt = [0x11u8, 0x22, 0x33, 0x44];
    let mut r = Vec::new();
    r.extend_from_slice(&5u32.to_be_bytes());
    r.extend_from_slice(&salt);
    if write_pg_message(stream, b'R', &r).await.is_err() {
        return false;
    }
    let Ok((b'p', body)) = read_pg_message(stream).await else {
        return false;
    };
    let got = String::from_utf8_lossy(body.strip_suffix(&[0]).unwrap_or(&body));
    let expected = mock_pg_md5_password("pguser", "dbpass", salt);
    if got != expected {
        let _ = write_pg_message(stream, b'E', b"Mbad password\0\0").await;
        return false;
    }
    let mut ok = Vec::new();
    append_pg_message(&mut ok, b'R', &0u32.to_be_bytes());
    append_pg_message(&mut ok, b'Z', b"I");
    stream.write_all(&ok).await.is_ok()
}

async fn auth_mock_pg_scram<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
    sc: &ScramCredential,
) -> bool {
    let mut sasl_init = Vec::new();
    sasl_init.extend_from_slice(&10u32.to_be_bytes());
    sasl_init.extend_from_slice(b"SCRAM-SHA-256\0\0");
    if write_pg_message(stream, b'R', &sasl_init).await.is_err() {
        return false;
    }

    let Ok((b'p', body)) = read_pg_message(stream).await else {
        return false;
    };
    let nul = body.iter().position(|&b| b == 0).unwrap_or(0);
    let c1 = &body[nul + 5..];
    let mut srv = ScramServerState::new();
    let ScramStepResult::Continue { auth_data } = srv.step(c1, |u| {
        (u == "pguser" || u == "*" || u.is_empty()).then(|| sc.clone())
    }) else {
        let _ = write_pg_message(stream, b'E', b"Mscram fail\0\0").await;
        return false;
    };
    let mut cont = Vec::new();
    cont.extend_from_slice(&11u32.to_be_bytes());
    cont.extend_from_slice(&auth_data);
    let _ = write_pg_message(stream, b'R', &cont).await;

    let Ok((b'p', c2)) = read_pg_message(stream).await else {
        return false;
    };
    let ScramStepResult::Success {
        server_final_data, ..
    } = srv.step(&c2, |u| {
        (u == "pguser" || u == "*" || u.is_empty()).then(|| sc.clone())
    })
    else {
        let _ = write_pg_message(stream, b'E', b"Mbad proof\0\0").await;
        return false;
    };
    let mut fin = Vec::new();
    fin.extend_from_slice(&12u32.to_be_bytes());
    fin.extend_from_slice(&server_final_data);
    let mut out = Vec::new();
    append_pg_message(&mut out, b'R', &fin);
    append_pg_message(&mut out, b'R', &0u32.to_be_bytes());
    append_pg_message(&mut out, b'Z', b"I");
    stream.write_all(&out).await.is_ok()
}

async fn spawn_mock_pg_server(mode: MockPgAuthMode) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let alice_hash = hash_password_with_algo(
        b"mqtt-secret",
        "pgsalt",
        PasswordHashAlgo::Pbkdf2Sha256 { iterations: 1000 },
    );
    let pg_scram = ScramCredential::generate(b"dbpass", 4096, false);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let ah = alice_hash.clone();
            let sc = pg_scram.clone();
            tokio::spawn(async move {
                if read_startup_packet(&mut sock).await.is_err() {
                    return;
                }
                let authed = match mode {
                    MockPgAuthMode::Md5 => auth_mock_pg_md5(&mut sock).await,
                    MockPgAuthMode::ScramSha256 => auth_mock_pg_scram(&mut sock, &sc).await,
                };
                if authed {
                    serve_pg_extended_loop(&mut sock, &ah, "pgsalt", "t").await;
                }
            });
        }
    });
    addr
}

fn parse_pg_bind_params(body: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let p1 = body.iter().position(|&b| b == 0).unwrap_or(0) + 1;
    let p2 = body[p1..].iter().position(|&b| b == 0).unwrap_or(0) + p1 + 1;
    let fmt_cnt = u16::from_be_bytes([body[p2], body[p2 + 1]]) as usize;
    let mut pos = p2 + 2 + fmt_cnt * 2;
    let param_cnt = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    for _ in 0..param_cnt {
        let plen = i32::from_be_bytes([body[pos], body[pos + 1], body[pos + 2], body[pos + 3]]);
        pos += 4;
        if plen >= 0 {
            let u = plen as usize;
            out.push(String::from_utf8_lossy(&body[pos..pos + u]).into_owned());
            pos += u;
        }
    }
    out
}

fn encode_param_description(param_count: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + (param_count as usize) * 4);
    out.extend_from_slice(&param_count.to_be_bytes());
    for _ in 0..param_count {
        out.extend_from_slice(&PG_TEXT_OID.to_be_bytes());
    }
    out
}

fn encode_row_description(cols: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(cols.len() as u16).to_be_bytes());
    for name in cols {
        out.extend_from_slice(name.as_bytes());
        out.push(0);
        out.extend_from_slice(&0i32.to_be_bytes()); // table OID
        out.extend_from_slice(&0i16.to_be_bytes()); // col attr
        out.extend_from_slice(&PG_TEXT_OID.to_be_bytes());
        out.extend_from_slice(&(-1i16).to_be_bytes());
        out.extend_from_slice(&(-1i32).to_be_bytes());
        out.extend_from_slice(&0i16.to_be_bytes()); // text format
    }
    out
}

async fn serve_pg_extended_loop<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
    alice_hash: &str,
    salt: &str,
    is_super: &str,
) {
    let mut last_sql = String::new();
    let mut last_params: Vec<String> = Vec::new();
    let mut pending_ops: Vec<u8> = Vec::new();

    while let Ok((tag, body)) = read_pg_message(stream).await {
        match tag {
            b'P' => {
                let start = body.iter().position(|&b| b == 0).map_or(0, |p| p + 1);
                let end = body[start..]
                    .iter()
                    .position(|&b| b == 0)
                    .map_or(body.len(), |p| start + p);
                last_sql = String::from_utf8_lossy(&body[start..end]).into_owned();
                pending_ops.push(b'P');
            }
            b'D' => pending_ops.push(b'D'),
            b'B' => {
                last_params = parse_pg_bind_params(&body);
                pending_ops.push(b'B');
            }
            b'E' => pending_ops.push(b'E'),
            b'C' => pending_ops.push(b'C'),
            b'S' => {
                let mut out = Vec::new();
                for op in pending_ops.drain(..) {
                    match op {
                        b'P' => append_pg_message(&mut out, b'1', &[]),
                        b'D' => {
                            let param_cnt = if last_sql.contains("$2") {
                                2
                            } else if last_sql.contains("$1") {
                                1
                            } else {
                                0
                            };
                            append_pg_message(&mut out, b't', &encode_param_description(param_cnt));
                            append_pg_message(
                                &mut out,
                                b'T',
                                &encode_row_description(&["c1", "c2", "c3"]),
                            );
                        }
                        b'B' => append_pg_message(&mut out, b'2', &[]),
                        b'E' => {
                            if last_sql.contains("mqtt_user") {
                                if last_params.first().map(String::as_str) == Some("alice") {
                                    let row = encode_data_row(&[alice_hash, salt, is_super]);
                                    append_pg_message(&mut out, b'D', &row);
                                }
                            } else if last_sql.contains("mqtt_acl")
                                && last_params.first().map(String::as_str) == Some("alice")
                            {
                                let r1 = encode_data_row(&["publish", "allow", "pg/${clientid}/#"]);
                                let r2 = encode_data_row(&["subscribe", "deny", "secret/#"]);
                                append_pg_message(&mut out, b'D', &r1);
                                append_pg_message(&mut out, b'D', &r2);
                            }
                            append_pg_message(&mut out, b'C', b"SELECT 1\0");
                        }
                        b'C' => append_pg_message(&mut out, b'3', &[]),
                        _ => {}
                    }
                }
                append_pg_message(&mut out, b'Z', b"I");
                if stream.write_all(&out).await.is_err() {
                    break;
                }
            }
            b'X' => break,
            _ => {}
        }
    }
}

fn encode_data_row(cols: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(cols.len() as u16).to_be_bytes());
    for c in cols {
        out.extend_from_slice(&(c.len() as i32).to_be_bytes());
        out.extend_from_slice(c.as_bytes());
    }
    out
}

#[test]
fn test_md5_rfc1321_vector() {
    assert_eq!(
        hex::encode(Md5::digest(b"message digest")),
        "f96b697d7cb7938d525a2f31aaf161d0"
    );
}

#[tokio::test]
async fn test_pg_wire_v3_md5_and_scram_authn_authz() {
    for mode in [MockPgAuthMode::Md5, MockPgAuthMode::ScramSha256] {
        let addr = spawn_mock_pg_server(mode).await;
        let pg = PgAuthProvider::new(PgAuthConfig {
            enabled: true,
            host: addr.ip().to_string(),
            port: addr.port(),
            database: "mqtt".into(),
            username: "pguser".into(),
            password: "dbpass".into(),
            pool_size: 4,
            timeout_ms: 2000,
            ..Default::default()
        });

        assert_eq!(
            pg.authenticate("alice", b"mqtt-secret").await,
            DbAuthOutcome::Allow { is_superuser: true }
        );
        assert_eq!(
            pg.authenticate("alice", b"wrong").await,
            DbAuthOutcome::Deny
        );
        assert_eq!(
            pg.authenticate("nobody", b"any").await,
            DbAuthOutcome::Ignore
        );

        assert_eq!(
            pg.authorize(
                "dev1",
                Some("alice"),
                "127.0.0.1",
                None,
                AclAction::Publish,
                "pg/dev1/ok"
            )
            .await,
            Some(true)
        );
        assert_eq!(
            pg.authorize(
                "dev1",
                Some("alice"),
                "127.0.0.1",
                None,
                AclAction::Subscribe,
                "secret/x"
            )
            .await,
            Some(false)
        );
        assert_eq!(
            pg.authorize(
                "dev1",
                Some("alice"),
                "127.0.0.1",
                None,
                AclAction::Publish,
                "other/topic"
            )
            .await,
            None
        );
    }
}

async fn spawn_mock_pg_tls_server(
    acceptor: tokio_rustls::TlsAcceptor,
    alice_hash: String,
) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let Ok((mut tcp, _)) = listener.accept().await else {
            return;
        };
        let mut ssl_req = [0u8; 8];
        if tcp.read_exact(&mut ssl_req).await.is_err() {
            return;
        }
        let code = i32::from_be_bytes([ssl_req[4], ssl_req[5], ssl_req[6], ssl_req[7]]);
        if code != PG_SSL_REQUEST_CODE || tcp.write_all(b"S").await.is_err() {
            return;
        }
        let Ok(mut tls) = acceptor.accept(tcp).await else {
            return;
        };
        if read_startup_packet(&mut tls).await.is_err() {
            return;
        }
        let _ = write_pg_message(&mut tls, b'R', &3u32.to_be_bytes()).await;
        let Ok((b'p', pbody)) = read_pg_message(&mut tls).await else {
            return;
        };
        let got = String::from_utf8_lossy(pbody.strip_suffix(&[0]).unwrap_or(&pbody));
        if got != "tls-dbpass" {
            let _ = write_pg_message(&mut tls, b'E', b"Mbad pass\0\0").await;
            return;
        }
        let mut ok = Vec::new();
        append_pg_message(&mut ok, b'R', &0u32.to_be_bytes());
        append_pg_message(&mut ok, b'Z', b"I");
        if tls.write_all(&ok).await.is_ok() {
            serve_pg_extended_loop(&mut tls, &alice_hash, "tsalt", "f").await;
        }
    });
    addr
}

#[tokio::test]
async fn test_pg_wire_v3_sslrequest_tls_with_ca_verification() {
    let cert_key = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
    let ca_path = std::env::temp_dir().join(format!("relayx-pg-tls-ca-{}.pem", std::process::id()));
    std::fs::write(&ca_path, cert_key.cert.pem()).unwrap();

    let provider = relayx_common::tls::ring_provider();
    let cert_der = cert_key.cert.der().clone();
    let key_der =
        rustls::pki_types::PrivateKeyDer::try_from(cert_key.key_pair.serialize_der()).unwrap();
    let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
    let alice_hash = hash_password_with_algo(b"tls-pw", "tsalt", PasswordHashAlgo::Sha256);
    let addr = spawn_mock_pg_tls_server(acceptor, alice_hash).await;

    let pg = PgAuthProvider::new(PgAuthConfig {
        enabled: true,
        host: addr.ip().to_string(),
        port: addr.port(),
        database: "mqtt".into(),
        username: "pguser".into(),
        password: "tls-dbpass".into(),
        ssl: true,
        ca_cert_path: Some(ca_path.to_string_lossy().into_owned()),
        ssl_insecure_skip_verify: false,
        pool_size: 2,
        timeout_ms: 3000,
        ..Default::default()
    });

    assert_eq!(
        pg.authenticate("alice", b"tls-pw").await,
        DbAuthOutcome::Allow {
            is_superuser: false
        }
    );
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn test_pg_scram_rejects_rogue_server_skipping_sasl_final() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let sc = ScramCredential::generate(b"dbpass", 4096, false);

    tokio::spawn(async move {
        let Ok((mut sock, _)) = listener.accept().await else {
            return;
        };
        if read_startup_packet(&mut sock).await.is_err() {
            return;
        }
        let mut sasl_init = Vec::new();
        sasl_init.extend_from_slice(&10u32.to_be_bytes());
        sasl_init.extend_from_slice(b"SCRAM-SHA-256\0\0");
        let _ = write_pg_message(&mut sock, b'R', &sasl_init).await;

        let Ok((b'p', body)) = read_pg_message(&mut sock).await else {
            return;
        };
        let nul = body.iter().position(|&b| b == 0).unwrap_or(0);
        let c1 = &body[nul + 5..];
        let mut srv = ScramServerState::new();
        let ScramStepResult::Continue { auth_data } = srv.step(c1, |_| Some(sc.clone())) else {
            return;
        };
        let mut cont = Vec::new();
        cont.extend_from_slice(&11u32.to_be_bytes());
        cont.extend_from_slice(&auth_data);
        let _ = write_pg_message(&mut sock, b'R', &cont).await;

        let _ = read_pg_message(&mut sock).await;
        let mut forged = Vec::new();
        append_pg_message(&mut forged, b'R', &0u32.to_be_bytes());
        append_pg_message(&mut forged, b'Z', b"I");
        let _ = sock.write_all(&forged).await;
    });

    let pg = PgAuthProvider::new(PgAuthConfig {
        enabled: true,
        host: addr.ip().to_string(),
        port: addr.port(),
        database: "mqtt".into(),
        username: "pguser".into(),
        password: "dbpass".into(),
        pool_size: 1,
        timeout_ms: 2000,
        ..Default::default()
    });

    let err = pg.query_params("SELECT 1", &[]).await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
}
