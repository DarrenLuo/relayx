//! Phase 8 CLI subcommands: External KMS Vault (`/api/v5/vault/kms*`) and
//! Schema Validation / Message Transformation Pipelines (`/api/v5/schema_validation*`,
//! `/api/v5/message_transformation*`).

use clap::{Args, Subcommand};

/// Arguments for configuring the active KMS backend (`relayx-ctl kms configure`).
#[derive(Debug, Clone, Args)]
pub struct KmsConfigureArgs {
    /// Target KMS provider (`local | vault | aws_kms`).
    #[arg(long, default_value = "local")]
    pub provider: String,
    /// Active local key identifier (for `local`).
    #[arg(long)]
    pub active_key_id: Option<String>,
    /// 64-char hex or base64 32-byte master key (for `local`).
    #[arg(long)]
    pub master_key: Option<String>,
    /// HashiCorp Vault base URL (for `vault`).
    #[arg(long)]
    pub vault_addr: Option<String>,
    /// HashiCorp Vault Transit mount (default `transit`).
    #[arg(long)]
    pub vault_mount: Option<String>,
    /// HashiCorp Vault Transit key name (for `vault`).
    #[arg(long)]
    pub vault_key_name: Option<String>,
    /// Optional HashiCorp Vault Enterprise namespace.
    #[arg(long)]
    pub vault_namespace: Option<String>,
    /// HashiCorp Vault token (`X-Vault-Token`).
    #[arg(long)]
    pub vault_token: Option<String>,
    /// AWS region (for `aws_kms`).
    #[arg(long)]
    pub aws_region: Option<String>,
    /// AWS KMS key ID, ARN, or alias (for `aws_kms`).
    #[arg(long)]
    pub aws_key_id: Option<String>,
    /// Optional custom AWS KMS endpoint URL.
    #[arg(long)]
    pub aws_endpoint: Option<String>,
    /// AWS access key ID (for `aws_kms`).
    #[arg(long)]
    pub access_key_id: Option<String>,
    /// AWS secret access key (for `aws_kms`).
    #[arg(long)]
    pub secret_access_key: Option<String>,
    /// Local DEK cache TTL in seconds (for `aws_kms`).
    #[arg(long)]
    pub cache_ttl_secs: Option<u64>,
}

/// External KMS envelope encryption subcommands (`/api/v5/vault/kms*`).
#[derive(Debug, Subcommand)]
pub enum KmsCmd {
    /// Show secret-redacted active KMS backend status (`GET /api/v5/vault/kms`).
    Status,
    /// Configure the active KMS provider (`local`, `vault`, or `aws_kms`) (`PUT /api/v5/vault/kms`).
    Configure(Box<KmsConfigureArgs>),
    /// Run a live encrypt/decrypt roundtrip self-test (`POST /api/v5/vault/kms/test`).
    Test,
}

/// Topic-level Schema Validation and Message Transformation pipeline subcommands.
#[derive(Debug, Subcommand)]
pub enum PipelinesCmd {
    /// List registered schema validation rules (`GET /api/v5/schema_validation`).
    ListValidations,
    /// Show a single schema validation rule (`GET /api/v5/schema_validation/{name}`).
    ShowValidation {
        /// Validation rule name.
        name: String,
    },
    /// Delete a schema validation rule (`DELETE /api/v5/schema_validation/{name}`).
    DeleteValidation {
        /// Validation rule name.
        name: String,
    },
    /// Dry-run an existing schema validation rule (`POST /api/v5/schema_validation/test`).
    TestValidation {
        /// Registered validation rule name to evaluate.
        #[arg(long)]
        rule: String,
        /// Sample MQTT topic.
        #[arg(long)]
        topic: String,
        /// Sample UTF-8 payload string.
        #[arg(long)]
        payload: String,
    },
    /// List registered message transformation rules (`GET /api/v5/message_transformation`).
    ListTransforms,
    /// Show a single message transformation rule (`GET /api/v5/message_transformation/{name}`).
    ShowTransform {
        /// Transformation rule name.
        name: String,
    },
    /// Delete a message transformation rule (`DELETE /api/v5/message_transformation/{name}`).
    DeleteTransform {
        /// Transformation rule name.
        name: String,
    },
    /// Dry-run an existing message transformation rule (`POST /api/v5/message_transformation/test`).
    TestTransform {
        /// Registered transformation rule name to evaluate.
        #[arg(long)]
        rule: String,
        /// Sample MQTT topic.
        #[arg(long)]
        topic: String,
        /// Sample UTF-8 payload string.
        #[arg(long)]
        payload: String,
        /// Sample MQTT QoS (`0`, `1`, or `2`).
        #[arg(long, default_value_t = 0)]
        qos: u8,
        /// Sample retain flag.
        #[arg(long, default_value_t = false)]
        retain: bool,
    },
}
