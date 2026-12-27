mod args;
mod listeners;

use args::{run_healthcheck, Args};
use clap::Parser;
use listeners::{start_listeners_and_gateways, wait_shutdown_signal};
use relayx_core::Broker;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();

    if let Some(url) = args.healthcheck.as_deref() {
        match run_healthcheck(url) {
            Ok(()) => std::process::exit(0),
            Err(e) => {
                eprintln!("healthcheck failed for {}: {}", url, e);
                std::process::exit(1);
            }
        }
    }

    let filter = EnvFilter::try_new(&args.log_level).unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let (config, workers) = args.into_broker_config()?;

    let mut rt_builder = tokio::runtime::Builder::new_multi_thread();
    rt_builder.enable_all();
    if let Some(w) = workers {
        rt_builder.worker_threads(w.max(1));
    }
    let runtime = rt_builder.build()?;

    runtime.block_on(async move {
        let broker = Broker::try_new(config)?;
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        start_listeners_and_gateways(&broker, &shutdown_rx).await?;
        broker.spawn_sys_publisher(shutdown_rx.clone());

        let broker_sig = Arc::clone(&broker);
        let shutdown_timeout = Duration::from_secs(broker.config.graceful_shutdown_timeout_secs);
        tokio::spawn(async move {
            wait_shutdown_signal().await;
            broker_sig.begin_graceful_shutdown(shutdown_timeout).await;
            let _ = shutdown_tx.send(true);
        });

        while !*shutdown_rx.borrow() {
            if shutdown_rx.changed().await.is_err() {
                break;
            }
        }
        broker.shutdown_subsystems();
        Ok::<(), Box<dyn std::error::Error>>(())
    })
}
