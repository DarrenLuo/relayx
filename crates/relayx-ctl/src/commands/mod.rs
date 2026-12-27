//! Per-domain CLI command dispatchers for `relayx-ctl`.

mod cluster;
mod enterprise;
mod messaging;
mod ops;
mod phase7;
mod phase8;
mod phase9;
mod security;

pub(crate) use ops::{run_migrate_config, MigrateConfigOpts};

use crate::cli::Commands;
use crate::client::{CtlClient, CtlError};
use serde_json::Value;

/// Dispatch a parsed CLI subcommand to its REST API domain handler.
pub async fn dispatch(client: &CtlClient, cmd: Commands) -> Result<(Value, String), CtlError> {
    match cmd {
        Commands::Status => cluster::status(client).await,
        Commands::Nodes => cluster::nodes(client).await,
        Commands::Cluster { action } => cluster::cluster(client, action).await,
        Commands::Listeners { action } => phase7::listeners(client, action).await,
        Commands::Connectors { action } => phase7::connectors(client, action).await,
        Commands::Queues { action } => phase7::queues(client, action).await,
        Commands::Streams { action } => phase7::streams(client, action).await,
        Commands::Monitor => cluster::monitor(client).await,
        Commands::Health => cluster::health(client).await,
        Commands::Clients { action } => messaging::clients(client, action).await,
        Commands::Subscriptions { action } => messaging::subscriptions(client, action).await,
        Commands::Routes { action } => messaging::routes(client, action).await,
        Commands::Publish {
            topic,
            payload,
            qos,
            retain,
        } => messaging::publish(client, topic, payload, qos, retain).await,
        Commands::Retainer { action } => messaging::retainer(client, action).await,
        Commands::Delayed { action } => messaging::delayed(client, action).await,
        Commands::Rules { action } => messaging::rules(client, action).await,
        other => dispatch_security_and_ops(client, other).await,
    }
}

async fn dispatch_security_and_ops(
    client: &CtlClient,
    cmd: Commands,
) -> Result<(Value, String), CtlError> {
    match cmd {
        Commands::Users { action } => security::users(client, action).await,
        Commands::Acl { action } => security::acl(client, action).await,
        Commands::Banned { action } => security::banned(client, action).await,
        Commands::Login { username, password } => security::login(client, username, password).await,
        Commands::ApiKeys { action } => security::api_keys(client, action).await,
        Commands::Alarms { action } => ops::alarms(client, action).await,
        Commands::Metrics => ops::metrics(client).await,
        Commands::Stats => ops::stats(client).await,
        Commands::Trace { action } => ops::trace(client, action).await,
        Commands::Gateways { action } => ops::gateways(client, action).await,
        Commands::Bridges { action } => ops::bridges(client, action).await,
        Commands::Exhook { action } => ops::exhook(client, action).await,
        Commands::Configs { action } => ops::configs(client, action).await,
        Commands::Backup { action } => ops::backup(client, action).await,
        other => dispatch_enterprise(client, other).await,
    }
}

async fn dispatch_enterprise(
    client: &CtlClient,
    cmd: Commands,
) -> Result<(Value, String), CtlError> {
    match cmd {
        Commands::Rebalance { action } => enterprise::rebalance(client, action).await,
        Commands::Namespaces { action } => enterprise::namespaces(client, action).await,
        Commands::Plugins { action } => enterprise::plugins(client, action).await,
        Commands::Otel { action } => enterprise::otel(client, action).await,
        Commands::Sso { action } => enterprise::sso(client, action).await,
        Commands::Kms { action } => phase8::kms(client, action).await,
        Commands::Pipelines { action } => phase8::pipelines(client, action).await,
        Commands::ConnectorPlugins { action } => phase9::connector_plugins(client, action).await,
        Commands::AuditExport { action } => phase9::audit_export(client, action).await,
        Commands::MigrateConfig { .. } | Commands::Operator(_) => {
            unreachable!("handled locally in execute()")
        }
        _ => unreachable!("handled in primary dispatch"),
    }
}
