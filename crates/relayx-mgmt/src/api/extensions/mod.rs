//! Extension platform endpoints: Data Bridges, Multi-Protocol Gateways,
//! Schema Registry, and ExHook servers.

mod bridges;
mod exhook;
mod gateways;
mod schemas;

pub use bridges::{create_bridge, delete_bridge, get_bridge, list_bridges, update_bridge};
pub use exhook::{
    create_exhook, delete_exhook, get_exhook, list_exhook_hooks, list_exhooks, move_exhook,
    update_exhook, MoveExHookReq, UpdateExHookReq,
};
pub use gateways::{
    disable_gateway, enable_gateway, get_gateway, list_gateway_clients, list_gateways,
    update_gateway, UpdateGatewayReq,
};
pub use schemas::{
    create_schema, delete_schema, get_schema, list_schemas, validate_schema, ValidateSchemaReq,
};
