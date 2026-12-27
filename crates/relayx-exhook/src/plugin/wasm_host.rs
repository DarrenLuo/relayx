//! Safe zero-`unsafe` Wasmtime host ABI (`"env"` module) for WebAssembly EMQX plugins.
//!
//! All host calls read/write guest linear memory through bounds-checked `Memory::read` and
//! `Memory::write`, enforce strict key/value/payload size limits, and charge proportional host
//! fuel before allocating or cloning buffers.

use super::sandbox::{extract_field, field_raw_byte_len, EvalEffects, MAX_OUTPUT_PAYLOAD_BYTES};
use super::script::MatchField;
use super::PluginError;
use crate::topic::topic_matches_filter;
use crate::types::HookRequest;
use dashmap::DashMap;
use std::sync::Arc;
use wasmtime::{Caller, Error as WasmError, Linker, Memory, StoreLimits, Trap};

const MAX_KV_KEY_BYTES: usize = 256;
const MAX_TOPIC_BYTES: usize = 65_535;
const MAX_PROP_KEY_BYTES: usize = 256;

/// Allowed `"env"` host import names exported to sandboxed WebAssembly plugin modules.
pub(super) const ALLOWED_ENV_IMPORTS: &[&str] = &[
    "get_topic",
    "get_client_id",
    "get_username",
    "get_peerhost",
    "get_payload",
    "get_header",
    "topic_matches",
    "kv_get",
    "kv_set",
    "kv_incr",
    "allow",
    "deny",
    "drop_message",
    "stop_chain",
    "rewrite_topic",
    "prefix_topic",
    "set_payload",
    "add_prop",
];

/// Per-invocation mutable store state owned by [`wasmtime::Store`].
pub(super) struct WasmHostState {
    pub(super) limits: StoreLimits,
    pub(super) req: HookRequest,
    pub(super) effects: EvalEffects,
    pub(super) kv_state: Arc<DashMap<String, Vec<u8>>>,
    pub(super) max_state_keys: usize,
    pub(super) max_value_bytes: usize,
}

/// Bind all `"env"` host functions onto `linker`.
pub(super) fn register_host_functions(
    linker: &mut Linker<WasmHostState>,
) -> Result<(), PluginError> {
    register_context_readers(linker)?;
    register_kv_functions(linker)?;
    register_action_functions(linker)?;
    Ok(())
}

fn map_link_err(err: WasmError) -> PluginError {
    PluginError::InvalidManifest(format!("failed binding Wasm host function: {}", err))
}

fn register_context_readers(linker: &mut Linker<WasmHostState>) -> Result<(), PluginError> {
    bind_field_getter(linker, "get_topic", MatchField::Topic)?;
    bind_field_getter(linker, "get_client_id", MatchField::ClientId)?;
    bind_field_getter(linker, "get_username", MatchField::Username)?;
    bind_field_getter(linker, "get_peerhost", MatchField::PeerHost)?;

    linker
        .func_wrap(
            "env",
            "get_payload",
            |mut caller: Caller<'_, WasmHostState>,
             dst_ptr: i32,
             dst_cap: i32|
             -> Result<i32, WasmError> {
                let raw_len = caller
                    .data()
                    .effects
                    .msg
                    .as_ref()
                    .map(|m| m.payload.len())
                    .unwrap_or(0);
                if dst_cap == 0 {
                    return Ok(raw_len.min(i32::MAX as usize) as i32);
                }
                charge_host_fuel(&mut caller, raw_len)?;
                let payload = caller
                    .data()
                    .effects
                    .msg
                    .as_ref()
                    .map(|m| m.payload.clone())
                    .unwrap_or_default();
                Ok(write_guest_bytes(&mut caller, dst_ptr, dst_cap, &payload))
            },
        )
        .map_err(map_link_err)?;

    bind_get_header(linker)?;

    linker
        .func_wrap(
            "env",
            "topic_matches",
            |mut caller: Caller<'_, WasmHostState>,
             topic_ptr: i32,
             topic_len: i32,
             filter_ptr: i32,
             filter_len: i32|
             -> Result<i32, WasmError> {
                let Some(topic) =
                    read_guest_string(&mut caller, topic_ptr, topic_len, MAX_TOPIC_BYTES)?
                else {
                    return Ok(-1);
                };
                let Some(filter) =
                    read_guest_string(&mut caller, filter_ptr, filter_len, MAX_TOPIC_BYTES)?
                else {
                    return Ok(-1);
                };
                Ok(i32::from(topic_matches_filter(&topic, &filter)))
            },
        )
        .map_err(map_link_err)?;

    Ok(())
}

fn bind_get_header(linker: &mut Linker<WasmHostState>) -> Result<(), PluginError> {
    linker
        .func_wrap(
            "env",
            "get_header",
            |mut caller: Caller<'_, WasmHostState>,
             key_ptr: i32,
             key_len: i32,
             dst_ptr: i32,
             dst_cap: i32|
             -> Result<i32, WasmError> {
                let Some(key) =
                    read_guest_string(&mut caller, key_ptr, key_len, MAX_PROP_KEY_BYTES)?
                else {
                    return Ok(-1);
                };
                let field = MatchField::Header(key.clone());
                let raw_len = {
                    let st = caller.data();
                    let present = st
                        .effects
                        .msg
                        .as_ref()
                        .and_then(|m| m.headers.get(&key))
                        .or_else(|| st.req.props.get(&key))
                        .is_some();
                    if !present {
                        return Ok(-1);
                    }
                    field_raw_byte_len(&field, &st.req, st.effects.msg.as_ref())
                };
                if dst_cap == 0 {
                    return Ok(raw_len.min(i32::MAX as usize) as i32);
                }
                charge_host_fuel(&mut caller, raw_len)?;
                let value = {
                    let st = caller.data();
                    extract_field(&field, &st.req, st.effects.msg.as_ref())
                        .map(|c| c.into_owned().into_bytes())
                };
                let Some(bytes) = value else {
                    return Ok(-1);
                };
                Ok(write_guest_bytes(&mut caller, dst_ptr, dst_cap, &bytes))
            },
        )
        .map_err(map_link_err)?;
    Ok(())
}

fn bind_field_getter(
    linker: &mut Linker<WasmHostState>,
    name: &'static str,
    field: MatchField,
) -> Result<(), PluginError> {
    linker
        .func_wrap(
            "env",
            name,
            move |mut caller: Caller<'_, WasmHostState>,
                  dst_ptr: i32,
                  dst_cap: i32|
                  -> Result<i32, WasmError> {
                let raw_len = {
                    let st = caller.data();
                    field_raw_byte_len(&field, &st.req, st.effects.msg.as_ref())
                };
                if dst_cap == 0 {
                    return Ok(raw_len.min(i32::MAX as usize) as i32);
                }
                charge_host_fuel(&mut caller, raw_len)?;
                let bytes = {
                    let st = caller.data();
                    extract_field(&field, &st.req, st.effects.msg.as_ref())
                        .map(|c| c.into_owned().into_bytes())
                        .unwrap_or_default()
                };
                Ok(write_guest_bytes(&mut caller, dst_ptr, dst_cap, &bytes))
            },
        )
        .map_err(map_link_err)?;
    Ok(())
}

fn register_kv_functions(linker: &mut Linker<WasmHostState>) -> Result<(), PluginError> {
    linker
        .func_wrap(
            "env",
            "kv_get",
            |mut caller: Caller<'_, WasmHostState>,
             key_ptr: i32,
             key_len: i32,
             dst_ptr: i32,
             dst_cap: i32|
             -> Result<i32, WasmError> {
                let Some(key) = read_guest_string(&mut caller, key_ptr, key_len, MAX_KV_KEY_BYTES)?
                else {
                    return Ok(-1);
                };
                let val_len = caller.data().kv_state.get(&key).map(|v| v.len());
                let Some(len) = val_len else {
                    return Ok(-1);
                };
                if dst_cap == 0 {
                    return Ok(len.min(i32::MAX as usize) as i32);
                }
                charge_host_fuel(&mut caller, len)?;
                let Some(bytes) = caller.data().kv_state.get(&key).map(|v| v.clone()) else {
                    return Ok(-1);
                };
                Ok(write_guest_bytes(&mut caller, dst_ptr, dst_cap, &bytes))
            },
        )
        .map_err(map_link_err)?;

    linker
        .func_wrap(
            "env",
            "kv_set",
            |mut caller: Caller<'_, WasmHostState>,
             key_ptr: i32,
             key_len: i32,
             val_ptr: i32,
             val_len: i32|
             -> Result<i32, WasmError> {
                let max_val = caller.data().max_value_bytes;
                let Some(key) = read_guest_string(&mut caller, key_ptr, key_len, MAX_KV_KEY_BYTES)?
                else {
                    return Ok(-1);
                };
                if key.is_empty() {
                    return Ok(-1);
                }
                let Some(val) = read_guest_bytes(&mut caller, val_ptr, val_len, max_val)? else {
                    return Ok(-1);
                };
                let st = caller.data();
                if st.kv_state.contains_key(&key) || st.kv_state.len() < st.max_state_keys {
                    st.kv_state.insert(key, val);
                    Ok(0)
                } else {
                    Ok(-1)
                }
            },
        )
        .map_err(map_link_err)?;

    linker
        .func_wrap(
            "env",
            "kv_incr",
            |mut caller: Caller<'_, WasmHostState>,
             key_ptr: i32,
             key_len: i32,
             delta: i64|
             -> Result<i64, WasmError> {
                let Some(key) = read_guest_string(&mut caller, key_ptr, key_len, MAX_KV_KEY_BYTES)?
                else {
                    return Ok(0);
                };
                if key.is_empty() {
                    return Ok(0);
                }
                let st = caller.data();
                if let Some(mut entry) = st.kv_state.get_mut(&key) {
                    let next = decode_i64(&entry).saturating_add(delta);
                    *entry = next.to_le_bytes().to_vec();
                    return Ok(next);
                }
                if st.kv_state.len() >= st.max_state_keys {
                    return Ok(0);
                }
                let mut entry = st
                    .kv_state
                    .entry(key)
                    .or_insert_with(|| 0i64.to_le_bytes().to_vec());
                let next = decode_i64(&entry).saturating_add(delta);
                *entry = next.to_le_bytes().to_vec();
                Ok(next)
            },
        )
        .map_err(map_link_err)?;

    Ok(())
}

fn register_action_functions(linker: &mut Linker<WasmHostState>) -> Result<(), PluginError> {
    register_decision_functions(linker)?;
    register_mutation_functions(linker)
}

fn register_decision_functions(linker: &mut Linker<WasmHostState>) -> Result<(), PluginError> {
    linker
        .func_wrap("env", "allow", |mut caller: Caller<'_, WasmHostState>| {
            let eff = &mut caller.data_mut().effects;
            eff.bool_decision = Some(true);
            eff.stopped = true;
        })
        .map_err(map_link_err)?;

    linker
        .func_wrap("env", "deny", |mut caller: Caller<'_, WasmHostState>| {
            let eff = &mut caller.data_mut().effects;
            eff.bool_decision = Some(false);
            eff.stopped = true;
        })
        .map_err(map_link_err)?;

    linker
        .func_wrap(
            "env",
            "drop_message",
            |mut caller: Caller<'_, WasmHostState>| {
                let eff = &mut caller.data_mut().effects;
                eff.dropped = true;
                eff.stopped = true;
            },
        )
        .map_err(map_link_err)?;

    linker
        .func_wrap(
            "env",
            "stop_chain",
            |mut caller: Caller<'_, WasmHostState>| {
                caller.data_mut().effects.stopped = true;
            },
        )
        .map_err(map_link_err)?;

    Ok(())
}

fn register_mutation_functions(linker: &mut Linker<WasmHostState>) -> Result<(), PluginError> {
    linker
        .func_wrap(
            "env",
            "rewrite_topic",
            |mut caller: Caller<'_, WasmHostState>, ptr: i32, len: i32| -> Result<i32, WasmError> {
                let Some(topic) = read_guest_string(&mut caller, ptr, len, MAX_TOPIC_BYTES)? else {
                    return Ok(-1);
                };
                caller.data_mut().effects.rewrite_topic(topic);
                Ok(0)
            },
        )
        .map_err(map_link_err)?;

    linker
        .func_wrap(
            "env",
            "prefix_topic",
            |mut caller: Caller<'_, WasmHostState>, ptr: i32, len: i32| -> Result<i32, WasmError> {
                let Some(prefix) = read_guest_string(&mut caller, ptr, len, MAX_TOPIC_BYTES)?
                else {
                    return Ok(-1);
                };
                caller.data_mut().effects.prefix_topic(&prefix);
                Ok(0)
            },
        )
        .map_err(map_link_err)?;

    linker
        .func_wrap(
            "env",
            "set_payload",
            |mut caller: Caller<'_, WasmHostState>, ptr: i32, len: i32| -> Result<i32, WasmError> {
                let Some(bytes) =
                    read_guest_bytes(&mut caller, ptr, len, MAX_OUTPUT_PAYLOAD_BYTES)?
                else {
                    return Ok(-1);
                };
                caller.data_mut().effects.set_payload(&bytes);
                Ok(0)
            },
        )
        .map_err(map_link_err)?;

    linker
        .func_wrap(
            "env",
            "add_prop",
            |mut caller: Caller<'_, WasmHostState>,
             key_ptr: i32,
             key_len: i32,
             val_ptr: i32,
             val_len: i32|
             -> Result<i32, WasmError> {
                let max_val = caller.data().max_value_bytes;
                let Some(key) =
                    read_guest_string(&mut caller, key_ptr, key_len, MAX_PROP_KEY_BYTES)?
                else {
                    return Ok(-1);
                };
                let Some(val) = read_guest_string(&mut caller, val_ptr, val_len, max_val)? else {
                    return Ok(-1);
                };
                caller.data_mut().effects.add_user_property(key, val);
                Ok(0)
            },
        )
        .map_err(map_link_err)?;

    Ok(())
}

pub(super) fn decode_i64(bytes: &[u8]) -> i64 {
    if bytes.len() == 8 {
        let mut arr = [0u8; 8];
        arr.copy_from_slice(bytes);
        i64::from_le_bytes(arr)
    } else {
        std::str::from_utf8(bytes)
            .ok()
            .and_then(|s| s.trim().parse::<i64>().ok())
            .unwrap_or(0)
    }
}

fn guest_memory(caller: &mut Caller<'_, WasmHostState>) -> Option<Memory> {
    caller.get_export("memory").and_then(|e| e.into_memory())
}

fn charge_host_fuel(caller: &mut Caller<'_, WasmHostState>, bytes: usize) -> Result<(), WasmError> {
    let cost = ((bytes / 256) as u64).max(1);
    let rem = caller.get_fuel().unwrap_or(0);
    if rem < cost {
        let _ = caller.set_fuel(0);
        return Err(Trap::OutOfFuel.into());
    }
    caller.set_fuel(rem - cost)?;
    Ok(())
}

fn read_guest_bytes(
    caller: &mut Caller<'_, WasmHostState>,
    ptr: i32,
    len: i32,
    max_len: usize,
) -> Result<Option<Vec<u8>>, WasmError> {
    if ptr < 0 || len < 0 {
        return Ok(None);
    }
    let len_u = len as usize;
    if len_u > max_len {
        return Ok(None);
    }
    charge_host_fuel(caller, len_u)?;
    if len_u == 0 {
        return Ok(Some(Vec::new()));
    }
    let Some(mem) = guest_memory(caller) else {
        return Ok(None);
    };
    let mut buf = vec![0u8; len_u];
    if mem.read(&*caller, ptr as usize, &mut buf).is_err() {
        return Ok(None);
    }
    Ok(Some(buf))
}

fn read_guest_string(
    caller: &mut Caller<'_, WasmHostState>,
    ptr: i32,
    len: i32,
    max_len: usize,
) -> Result<Option<String>, WasmError> {
    let Some(bytes) = read_guest_bytes(caller, ptr, len, max_len)? else {
        return Ok(None);
    };
    Ok(String::from_utf8(bytes).ok())
}

fn write_guest_bytes(
    caller: &mut Caller<'_, WasmHostState>,
    dst_ptr: i32,
    dst_cap: i32,
    data: &[u8],
) -> i32 {
    if dst_ptr < 0 || dst_cap < 0 {
        return -1;
    }
    let Some(mem) = guest_memory(caller) else {
        return -1;
    };
    let n = data.len().min(dst_cap as usize);
    if mem
        .write(&mut *caller, dst_ptr as usize, &data[..n])
        .is_err()
    {
        return -1;
    }
    n.min(i32::MAX as usize) as i32
}
