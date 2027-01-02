mod args;
mod listeners;

use args::{run_healthcheck, Args};
use clap::Parser;
use listeners::{start_listeners_and_gateways, wait_shutdown_signal};
use relayx_core::Broker;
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

    let filter = match args.log_level.as_deref() {
        Some(level) => EnvFilter::try_new(level)?,
        None => EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
    };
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
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        start_listeners_and_gateways(&broker, &shutdown_rx).await?;
        broker.spawn_sys_publisher(shutdown_rx.clone());

        wait_shutdown_signal().await;
        let shutdown_timeout =
            Duration::from_secs(broker.config_snapshot().graceful_shutdown_timeout_secs);
        broker.begin_graceful_shutdown(shutdown_timeout).await;
        // Notify listener tasks only after connection teardown and storage finalization.
        let _ = shutdown_tx.send(true);
        Ok::<(), Box<dyn std::error::Error>>(())
    })
}
