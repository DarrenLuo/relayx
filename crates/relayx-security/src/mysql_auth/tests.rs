use super::*;
use crate::auth_ext::{hash_password_with_algo, PasswordHashAlgo};
use sha1::{Digest as Sha1Digest, Sha1};
use sha2::Sha256;
use std::collections::HashMap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const CLIENT_LONG_PASSWORD: u32 = 0x0000_0001;
const CLIENT_PROTOCOL_41: u32 = 0x0000_0200;
const CLIENT_SECURE_CONNECTION: u32 = 0x0000_8000;
const CLIENT_PLUGIN_AUTH: u32 = 0x0008_0000;
const CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA: u32 = 0x0020_0000;
const CLIENT_DEPRECATE_EOF: u32 = 0x0100_0000;

const COM_QUIT: u8 = 0x01;
const COM_QUERY: u8 = 0x03;
const COM_PING: u8 = 0x0E;
const COM_STMT_PREPARE: u8 = 0x16;
const COM_STMT_EXECUTE: u8 = 0x17;
const COM_STMT_CLOSE: u8 = 0x19;
const MYSQL_TYPE_VAR_STRING: u8 = 0xFD;

fn write_lenenc_int(dst: &mut Vec<u8>, val: u64) {
    if val < 251 {
        dst.push(val as u8);
    } else if val <= 0xFFFF {
        dst.push(0xFC);
        dst.extend_from_slice(&(val as u16).to_le_bytes());
    } else {
        dst.push(0xFD);
        dst.push((val & 0xFF) as u8);
        dst.push(((val >> 8) & 0xFF) as u8);
        dst.push(((val >> 16) & 0xFF) as u8);
    }
}

fn read_lenenc_int(data: &[u8], pos: &mut usize) -> io::Result<u64> {
    let first = *data
        .get(*pos)
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "lenenc eof"))?;
    *pos += 1;
    match first {
        0..=250 => Ok(u64::from(first)),
        0xFC => {
            let v = u16::from_le_bytes([data[*pos], data[*pos + 1]]);
            *pos += 2;
            Ok(u64::from(v))
        }
        0xFD => {
            let v = u64::from(data[*pos])
                | (u64::from(data[*pos + 1]) << 8)
                | (u64::from(data[*pos + 2]) << 16);
            *pos += 3;
            Ok(v)
        }
        _ => Err(io::Error::new(io::ErrorKind::InvalidData, "bad lenenc")),
    }
}

fn mock_plugin_scramble(plugin: &str, password: &[u8], scramble: &[u8]) -> Vec<u8> {
    if plugin == "caching_sha2_password" {
        let s1 = Sha256::digest(password);
        let s2 = Sha256::digest(s1);
        let mut h = Sha256::new();
        h.update(s2);
        h.update(scramble);
        let s3 = h.finalize();
        s1.iter().zip(s3.iter()).map(|(a, b)| a ^ b).collect()
    } else {
        let s1 = Sha1::digest(password);
        let s2 = Sha1::digest(s1);
        let mut h = Sha1::new();
        h.update(scramble);
        h.update(s2);
        let s3 = h.finalize();
        s1.iter().zip(s3.iter()).map(|(a, b)| a ^ b).collect()
    }
}

fn build_mock_col_def(name: &str, col_type: u8) -> Vec<u8> {
    let mut p = Vec::new();
    for s in ["def", "mqtt", "t", "t", name, name] {
        write_lenenc_int(&mut p, s.len() as u64);
        p.extend_from_slice(s.as_bytes());
    }
    p.push(0x0C);
    p.extend_from_slice(&45u16.to_le_bytes());
    p.extend_from_slice(&255u32.to_le_bytes());
    p.push(col_type);
    p.extend_from_slice(&0u16.to_le_bytes());
    p.push(0);
    p.extend_from_slice(&0u16.to_le_bytes());
    p
}

fn build_mock_binary_row(values: &[&str]) -> Vec<u8> {
    let mut p = Vec::new();
    p.push(0x00);
    let bm_len = (values.len() + 7 + 2) / 8;
    p.extend(std::iter::repeat_n(0u8, bm_len));
    for v in values {
        write_lenenc_int(&mut p, v.len() as u64);
        p.extend_from_slice(v.as_bytes());
    }
    p
}

async fn write_mock_pkt(stream: &mut TcpStream, seq: u8, payload: &[u8]) -> io::Result<()> {
    let len = payload.len();
    let mut frame = Vec::with_capacity(4 + len);
    frame.push((len & 0xFF) as u8);
    frame.push(((len >> 8) & 0xFF) as u8);
    frame.push(((len >> 16) & 0xFF) as u8);
    frame.push(seq);
    frame.extend_from_slice(payload);
    stream.write_all(&frame).await?;
    stream.flush().await
}

async fn read_mock_pkt(stream: &mut TcpStream) -> io::Result<(Vec<u8>, u8)> {
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    let len = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await?;
    Ok((body, hdr[3]))
}

async fn send_mock_handshake(
    stream: &mut TcpStream,
    plugin: &str,
    scramble: &[u8; 20],
) -> io::Result<()> {
    let caps = CLIENT_LONG_PASSWORD
        | CLIENT_PROTOCOL_41
        | CLIENT_SECURE_CONNECTION
        | CLIENT_PLUGIN_AUTH
        | CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA
        | CLIENT_DEPRECATE_EOF;
    let mut hs = Vec::new();
    hs.push(10);
    hs.extend_from_slice(b"8.0.36-mock\0");
    hs.extend_from_slice(&1u32.to_le_bytes());
    hs.extend_from_slice(&scramble[0..8]);
    hs.push(0);
    hs.extend_from_slice(&(caps as u16).to_le_bytes());
    hs.push(45);
    hs.extend_from_slice(&0x0002u16.to_le_bytes());
    hs.extend_from_slice(&((caps >> 16) as u16).to_le_bytes());
    hs.push(21);
    hs.extend_from_slice(&[0u8; 10]);
    hs.extend_from_slice(&scramble[8..20]);
    hs.push(0);
    hs.extend_from_slice(plugin.as_bytes());
    hs.push(0);
    write_mock_pkt(stream, 0, &hs).await
}

async fn authenticate_mock_client(
    stream: &mut TcpStream,
    plugin: &str,
    scramble: &[u8; 20],
) -> bool {
    let Ok((resp, seq)) = read_mock_pkt(stream).await else {
        return false;
    };
    let mut pos = 32;
    let u_nul = resp[pos..].iter().position(|&b| b == 0).unwrap_or(0);
    let user = String::from_utf8_lossy(&resp[pos..pos + u_nul]).into_owned();
    pos += u_nul + 1;
    let Ok(alen) = read_lenenc_int(&resp, &mut pos) else {
        return false;
    };
    let auth_bytes = &resp[pos..pos + (alen as usize)];
    let expected = mock_plugin_scramble(plugin, b"db-secret", scramble);
    if user != "myuser" || auth_bytes != expected.as_slice() {
        let mut err = vec![0xFF, 0x15, 0x04];
        err.extend_from_slice(b"#28000Access denied");
        let _ = write_mock_pkt(stream, seq.wrapping_add(1), &err).await;
        return false;
    }

    let mut s_next = seq.wrapping_add(1);
    if plugin == "caching_sha2_password" {
        let _ = write_mock_pkt(stream, s_next, &[0x01, 0x03]).await;
        s_next = s_next.wrapping_add(1);
    }
    let _ = write_mock_pkt(stream, s_next, &[0x00, 0, 0, 2, 0, 0, 0]).await;
    true
}

async fn handle_mock_prepare(
    stream: &mut TcpStream,
    pkt: &[u8],
    cseq: u8,
    stmts: &mut HashMap<u32, (String, usize)>,
    next_stmt_id: &mut u32,
) {
    let sql = String::from_utf8_lossy(&pkt[1..]).into_owned();
    let n_params = sql.matches('?').count();
    let n_cols = 3usize;
    let sid = *next_stmt_id;
    *next_stmt_id += 1;
    stmts.insert(sid, (sql, n_params));

    let mut ok = vec![0x00];
    ok.extend_from_slice(&sid.to_le_bytes());
    ok.extend_from_slice(&(n_cols as u16).to_le_bytes());
    ok.extend_from_slice(&(n_params as u16).to_le_bytes());
    ok.push(0);
    ok.extend_from_slice(&0u16.to_le_bytes());
    let mut s = cseq.wrapping_add(1);
    let _ = write_mock_pkt(stream, s, &ok).await;
    s = s.wrapping_add(1);
    for _ in 0..n_params {
        let _ = write_mock_pkt(stream, s, &build_mock_col_def("?", MYSQL_TYPE_VAR_STRING)).await;
        s = s.wrapping_add(1);
    }
    for _ in 0..n_cols {
        let _ = write_mock_pkt(stream, s, &build_mock_col_def("c", MYSQL_TYPE_VAR_STRING)).await;
        s = s.wrapping_add(1);
    }
}

async fn handle_mock_execute(
    stream: &mut TcpStream,
    pkt: &[u8],
    cseq: u8,
    stmts: &HashMap<u32, (String, usize)>,
    bob_hash: &str,
) -> bool {
    let sid = u32::from_le_bytes([pkt[1], pkt[2], pkt[3], pkt[4]]);
    let Some((sql, n_params)) = stmts.get(&sid) else {
        return false;
    };
    let bm_len = n_params.div_ceil(8);
    let mut pos = 10 + bm_len + 1 + n_params * 2;
    let mut params = Vec::new();
    for _ in 0..*n_params {
        let Ok(l) = read_lenenc_int(pkt, &mut pos) else {
            break;
        };
        params.push(String::from_utf8_lossy(&pkt[pos..pos + (l as usize)]).into_owned());
        pos += l as usize;
    }

    let mut s = cseq.wrapping_add(1);
    let _ = write_mock_pkt(stream, s, &[3]).await;
    s = s.wrapping_add(1);
    for cname in ["c1", "c2", "c3"] {
        let _ = write_mock_pkt(stream, s, &build_mock_col_def(cname, MYSQL_TYPE_VAR_STRING)).await;
        s = s.wrapping_add(1);
    }

    if sql.contains("mqtt_user") {
        if params.first().map(String::as_str) == Some("bob") {
            let row = build_mock_binary_row(&[bob_hash, "mysalt", "1"]);
            let _ = write_mock_pkt(stream, s, &row).await;
            s = s.wrapping_add(1);
        }
    } else if sql.contains("mqtt_acl") && params.first().map(String::as_str) == Some("bob") {
        let r1 = build_mock_binary_row(&["publish", "allow", "mysql/bob/#"]);
        let r2 = build_mock_binary_row(&["all", "deny", "admin/#"]);
        let _ = write_mock_pkt(stream, s, &r1).await;
        s = s.wrapping_add(1);
        let _ = write_mock_pkt(stream, s, &r2).await;
        s = s.wrapping_add(1);
    }
    let _ = write_mock_pkt(stream, s, &[0xFE, 0, 0, 2, 0, 0, 0]).await;
    true
}

async fn serve_mock_mysql_conn(mut stream: TcpStream, plugin: &'static str, bob_hash: String) {
    let scramble: [u8; 20] = *b"1234567890abcdefghij";
    if send_mock_handshake(&mut stream, plugin, &scramble)
        .await
        .is_err()
    {
        return;
    }
    if !authenticate_mock_client(&mut stream, plugin, &scramble).await {
        return;
    }

    let mut stmts: HashMap<u32, (String, usize)> = HashMap::new();
    let mut next_stmt_id = 1u32;
    while let Ok((pkt, cseq)) = read_mock_pkt(&mut stream).await {
        match pkt.first().copied() {
            Some(COM_PING | COM_QUERY) => {
                let _ =
                    write_mock_pkt(&mut stream, cseq.wrapping_add(1), &[0x00, 0, 0, 2, 0, 0, 0])
                        .await;
            }
            Some(COM_STMT_PREPARE) => {
                handle_mock_prepare(&mut stream, &pkt, cseq, &mut stmts, &mut next_stmt_id).await;
            }
            Some(COM_STMT_EXECUTE) => {
                if !handle_mock_execute(&mut stream, &pkt, cseq, &stmts, &bob_hash).await {
                    break;
                }
            }
            Some(COM_STMT_CLOSE) => {
                let sid = u32::from_le_bytes([pkt[1], pkt[2], pkt[3], pkt[4]]);
                stmts.remove(&sid);
            }
            Some(COM_QUIT) | None => break,
            _ => break,
        }
    }
}

async fn spawn_mock_mysql_server(plugin: &'static str) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let bob_hash = hash_password_with_algo(b"my-mqtt-pw", "mysalt", PasswordHashAlgo::Sha512);

    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let bh = bob_hash.clone();
            tokio::spawn(serve_mock_mysql_conn(sock, plugin, bh));
        }
    });
    addr
}

#[test]
fn test_sha1_rfc3174_vector() {
    assert_eq!(
        hex::encode(Sha1::digest(b"abc")),
        "a9993e364706816aba3e25717850c26c9cd0d89d"
    );
}

#[tokio::test]
async fn test_mysql_wire_native_and_caching_sha2_authn_authz() {
    for plugin in ["mysql_native_password", "caching_sha2_password"] {
        let addr = spawn_mock_mysql_server(plugin).await;
        let my = MysqlAuthProvider::new(MysqlAuthConfig {
            enabled: true,
            host: addr.ip().to_string(),
            port: addr.port(),
            database: "mqtt".into(),
            username: "myuser".into(),
            password: "db-secret".into(),
            pool_size: 4,
            timeout_ms: 2000,
            ..Default::default()
        });

        assert_eq!(
            my.authenticate("bob", b"my-mqtt-pw").await,
            DbAuthOutcome::Allow { is_superuser: true }
        );
        assert_eq!(my.authenticate("bob", b"bad-pw").await, DbAuthOutcome::Deny);
        assert_eq!(
            my.authenticate("ghost", b"any").await,
            DbAuthOutcome::Ignore
        );

        assert_eq!(
            my.authorize(
                "c1",
                Some("bob"),
                "127.0.0.1",
                None,
                AclAction::Publish,
                "mysql/bob/x"
            )
            .await,
            Some(true)
        );
        assert_eq!(
            my.authorize(
                "c1",
                Some("bob"),
                "127.0.0.1",
                None,
                AclAction::Subscribe,
                "admin/sys"
            )
            .await,
            Some(false)
        );
        assert_eq!(
            my.authorize(
                "c1",
                Some("bob"),
                "127.0.0.1",
                None,
                AclAction::Publish,
                "unmatched/t"
            )
            .await,
            None
        );
    }
}
