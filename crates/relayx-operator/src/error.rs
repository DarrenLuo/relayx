//! Error types for the RelayX Kubernetes Operator.

/// Error returned by Kubernetes Operator validation, API calls, or reconciliation.
#[derive(Debug, thiserror::Error)]
pub enum OperatorError {
    /// Operator or CRD specification failed validation.
    #[error("invalid operator configuration: {0}")]
    InvalidConfig(String),
    /// Kubernetes API or reconciliation error.
    #[error("kubernetes operator error: {0}")]
    Kubernetes(String),
}
