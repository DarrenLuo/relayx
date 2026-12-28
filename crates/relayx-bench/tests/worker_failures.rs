//! Exercise the CLI exit status and JSON report against loopback peers.

#[path = "../src/soak_test_mock.rs"]
mod mock;

use serde_json::Value;
use std::io;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;

async fn report(host: &str, args: &[&str], success: bool) -> io::Result<Value> {
    let output = tokio::time::timeout(
        Duration::from_secs(15),
        Command::new(env!("CARGO_BIN_EXE_relayx-bench"))
            .kill_on_drop(true)
            .args(["-H", host, "-V", "5", "--json"])
            .args(args)
            .output(),
    )
    .await??;
    assert_eq!(output.status.success(), success, "{output:?}");
    Ok(serde_json::from_slice(&output.stdout)?)
}

// These test clients have short CONNECT packets with single-byte remaining lengths.
async fn read_connect(listener: TcpListener) -> io::Result<TcpStream> {
    let (mut socket, _) = listener.accept().await?;
    assert_eq!(socket.read_u8().await?, 0x10);
    let len = socket.read_u8().await? as usize;
    assert!(len < 128);
    socket.read_exact(&mut vec![0; len]).await?;
    Ok(socket)
}

const CONNACK: [u8; 5] = [0x20, 3, 0, 0, 0];

async fn dropping_peer(ack: bool) -> io::Result<String> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let mut socket = read_connect(listener).await?;
        if ack {
            socket.write_all(&CONNACK).await?;
            socket.shutdown().await?;
        }
        Ok::<_, io::Error>(())
    });
    Ok(addr.to_string())
}

#[tokio::test]
async fn conn_reports_idle_disconnect_and_fails_only_if_none_connected() -> io::Result<()> {
    let (broker, _stop) = mock::spawn_mock_mqtt5_broker().await;
    let hosts = format!("{broker},{}", dropping_peer(true).await?);
    let result = report(&hosts, &["conn", "-c", "2", "--hold-secs", "1"], true).await?;
    assert_eq!(result["clients_connected"], 2);
    assert_eq!(result["clients_disconnected"], 1);
    assert_eq!(result["worker_errors"], 1);
    let failed = report(&dropping_peer(false).await?, &["conn", "-c", "1"], false).await?;
    assert_eq!(failed["clients_connected"], 0);
    assert_eq!(failed["clients_failed"], 1);
    Ok(())
}

#[tokio::test]
async fn pubsub_keeps_measuring_after_a_warmup_disconnect() -> io::Result<()> {
    let (broker, _stop) = mock::spawn_mock_mqtt5_broker().await;
    let hosts = format!("{broker},{}", dropping_peer(true).await?);
    let result = report(
        &hosts,
        &[
            "pubsub",
            "-p",
            "2",
            "-s",
            "1",
            "-q",
            "1",
            "-r",
            "20",
            "--warmup-secs",
            "1",
            "-d",
            "1",
        ],
        true,
    )
    .await?;
    assert_eq!(result["worker_errors"], 1);
    assert!(result["published"].as_u64().is_some_and(|n| n > 0));
    assert!(result["duration_secs"].as_f64().is_some_and(|n| n >= 0.99));
    Ok(())
}

#[tokio::test]
async fn soak_reports_a_failed_connection_but_fails_on_a_leak() -> io::Result<()> {
    let (broker, _stop) = mock::spawn_mock_mqtt5_broker().await;
    for leak in [false, true] {
        let (url, _status) =
            mock::spawn_mock_status_server(vec![100.0, if leak { 140.0 } else { 100.0 }]).await;
        let subs = format!("{broker},{}", dropping_peer(false).await?);
        let result = report(
            &broker.to_string(),
            &[
                "soak",
                "--sub-host",
                &subs,
                "--soak-conns",
                "3",
                "--soak-churn-pct",
                "0",
                "--soak-warmup-secs",
                "0",
                "--soak-secs",
                "1",
                "--soak-pub-rate",
                "20",
                "--status-url",
                &url,
            ],
            !leak,
        )
        .await?;
        assert_eq!(result["connect_failures"], 1);
        assert_eq!(result["worker_errors"], 1);
        assert_eq!(result["complete"], false);
        assert_eq!(result["leak_detected"], leak);
    }
    Ok(())
}

#[tokio::test]
async fn pubsub_fails_when_no_publisher_survives_warmup() -> io::Result<()> {
    let (broker, _stop) = mock::spawn_mock_mqtt5_broker().await;
    let subscriber = broker.to_string();
    let args = [
        "pubsub",
        "-p",
        "1",
        "-s",
        "1",
        "-q",
        "1",
        "--sub-host",
        &subscriber,
        "--warmup-secs",
        "1",
        "-d",
        "1",
    ];
    let result = report(&dropping_peer(true).await?, &args, false).await?;
    assert_eq!(result["published"], 0);
    assert_eq!(result["worker_errors"], 1);
    Ok(())
}

#[tokio::test]
async fn a_stalled_reader_does_not_turn_shutdown_into_a_worker_error() -> io::Result<()> {
    let (broker, _stop) = mock::spawn_mock_mqtt5_broker().await;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let host = listener.local_addr()?.to_string();
    // Keep the publisher's peer open without reading any data after CONNECT.
    let peer = tokio::spawn(async move {
        let mut socket = read_connect(listener).await?;
        socket.write_all(&CONNACK).await?;
        Ok::<_, io::Error>(socket)
    });
    let subscriber = broker.to_string();
    let args = [
        "pubsub",
        "-p",
        "1",
        "-s",
        "1",
        "-S",
        "4096",
        "--sub-host",
        &subscriber,
        "--warmup-secs",
        "0",
        "-d",
        "1",
    ];
    let result = report(&host, &args, true).await?;
    drop(peer.await??);
    assert!(result["published"].as_u64().is_some_and(|n| n > 0));
    assert_eq!(result["worker_errors"], 0);
    Ok(())
}
