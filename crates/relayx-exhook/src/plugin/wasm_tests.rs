use super::*;
use crate::types::HookMessage;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;

fn wasm_manifest(name: &str, hooks: Vec<HookPoint>, max_fuel: u64) -> PluginManifest {
    PluginManifest {
        name: name.to_string(),
        version: "1.0.0".to_string(),
        description: "Wasmtime test plugin".to_string(),
        authors: vec!["relayx".to_string()],
        hooks,
        topics: Vec::new(),
        priority: priority::HIGH,
        max_fuel,
    }
}

#[tokio::test]
async fn test_wasm_wat_topic_match_kv_incr_and_rewrite() {
    // WAT plugin:
    // 1. Increments persistent KV counter "seen"
    // 2. Checks if topic matches "factory/+/telemetry"
    // 3. Rewrites matching topics to "alerts/overheat" and adds header "x-wasm"="1"
    // 4. Prefixes non-matching topics with "normal/"
    let wat_source = r#"
        (module
          (import "env" "get_topic" (func $get_topic (param i32 i32) (result i32)))
          (import "env" "topic_matches" (func $topic_matches (param i32 i32 i32 i32) (result i32)))
          (import "env" "kv_incr" (func $kv_incr (param i32 i32 i64) (result i64)))
          (import "env" "rewrite_topic" (func $rewrite_topic (param i32 i32) (result i32)))
          (import "env" "prefix_topic" (func $prefix_topic (param i32 i32) (result i32)))
          (import "env" "add_prop" (func $add_prop (param i32 i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0)   "seen")
          (data (i32.const 16)  "factory/+/telemetry")
          (data (i32.const 48)  "alerts/overheat")
          (data (i32.const 80)  "normal/")
          (data (i32.const 96)  "x-wasm")
          (data (i32.const 112) "1")
          (func (export "on_hook") (param $hook_id i32) (result i32)
            (local $tlen i32)
            (drop (call $kv_incr (i32.const 0) (i32.const 4) (i64.const 1)))
            (local.set $tlen (call $get_topic (i32.const 256) (i32.const 256)))
            (if (call $topic_matches (i32.const 256) (local.get $tlen) (i32.const 16) (i32.const 19))
              (then
                (drop (call $rewrite_topic (i32.const 48) (i32.const 15)))
                (drop (call $add_prop (i32.const 96) (i32.const 6) (i32.const 112) (i32.const 1)))
              )
              (else
                (drop (call $prefix_topic (i32.const 80) (i32.const 7)))
              )
            )
            (i32.const 0)
          )
        )
    "#;

    let exhook = Arc::new(ExHookManager::new("wasm-node"));
    let pm = PluginManager::new(Arc::clone(&exhook));
    let manifest = wasm_manifest("wat-router", vec![HookPoint::MessagePublish], 100_000);
    pm.install_wasm_source(manifest, wat_source).unwrap();
    pm.start("wat-router").unwrap();

    let m1 = exhook
        .on_message_publish(HookMessage {
            from: "dev-A".into(),
            topic: "factory/l1/telemetry".into(),
            payload: b"ok".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(m1.topic, "alerts/overheat");
    assert_eq!(m1.headers.get("x-wasm").map(String::as_str), Some("1"));

    let m2 = exhook
        .on_message_publish(HookMessage {
            from: "dev-A".into(),
            topic: "sensors/room1".into(),
            payload: b"ok".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(m2.topic, "normal/sensors/room1");

    let view = pm.get("wat-router").unwrap();
    assert_eq!(view.metrics.executions, 2);
    assert!(view.metrics.total_fuel_consumed > 0);
}

#[tokio::test]
async fn test_wasm_binary_base64_auth_and_drop_and_hot_reload() {
    let deny_wat = r#"
        (module
          (import "env" "deny" (func $deny))
          (func (export "on_hook") (param i32) (result i32)
            (call $deny)
            (i32.const 0)
          )
        )
    "#;
    let allow_wat = r#"
        (module
          (func (export "on_hook") (param i32) (result i32)
            (i32.const 1)
          )
        )
    "#;
    let deny_b64 = BASE64.encode(wat::parse_str(deny_wat).unwrap());
    let allow_b64 = BASE64.encode(wat::parse_str(allow_wat).unwrap());

    let exhook = Arc::new(ExHookManager::new("wasm-bin-node"));
    let pm = PluginManager::new(Arc::clone(&exhook));
    let m1 = wasm_manifest("auth-wasm", vec![HookPoint::ClientAuthorize], 50_000);
    pm.install_vm_source(m1, &deny_b64).unwrap();
    pm.start("auth-wasm").unwrap();

    assert_eq!(
        exhook
            .on_client_authorize(
                crate::types::HookClientInfo::default(),
                crate::types::HookAuthzAction::Publish,
                "t/1"
            )
            .await,
        Some(false)
    );

    // Hot-reload using base64 .wasm binary while preserving running state
    let mut m2 = wasm_manifest("auth-wasm", vec![HookPoint::ClientAuthorize], 50_000);
    m2.version = "2.0.0".into();
    let reloaded = pm.reload_vm_source(m2, &allow_b64).unwrap();
    assert_eq!(reloaded.version, "2.0.0");
    assert_eq!(reloaded.status, PluginStatus::Running);
    assert_eq!(
        exhook
            .on_client_authorize(
                crate::types::HookClientInfo::default(),
                crate::types::HookAuthzAction::Publish,
                "t/1"
            )
            .await,
        Some(true)
    );
}

#[test]
fn test_wasm_fuel_exhaustion_memory_cap_and_kv_bounds() {
    // 1. Infinite loop in Wasm MUST trap with FuelExhausted
    let loop_wat = r#"
        (module
          (func (export "on_hook") (param i32) (result i32)
            (loop $inf
              (br $inf)
            )
            (i32.const 0)
          )
        )
    "#;
    let loop_plugin = WasmPlugin::from_wat(
        wasm_manifest("loop-wasm", vec![HookPoint::MessagePublish], 500),
        loop_wat,
    )
    .unwrap();
    let req = HookRequest::for_hook(HookPoint::MessagePublish);
    let err = loop_plugin
        .evaluate(HookPoint::MessagePublish, &req)
        .expect_err("infinite loop must trigger FuelExhausted");
    assert_eq!(err.limit, 500);
    assert_eq!(err.consumed, 500);

    // 2. Memory growth beyond StoreLimitsBuilder cap must fail cleanly (return -1, no OOM)
    let grow_wat = r#"
        (module
          (import "env" "kv_set" (func $kv_set (param i32 i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "grow_ok")
          (data (i32.const 8) "1")
          (func (export "on_hook") (param i32) (result i32)
            (if (i32.ne (memory.grow (i32.const 100)) (i32.const -1))
              (then
                (drop (call $kv_set (i32.const 0) (i32.const 7) (i32.const 8) (i32.const 1)))
              )
            )
            (i32.const 0)
          )
        )
    "#;
    let prog = WasmProgram {
        wat: Some(grow_wat.into()),
        max_memory_bytes: 2 * 65_536, // 2 pages = 128 KiB
        max_state_keys: 1,
        max_value_bytes: 16,
        ..WasmProgram::default()
    };
    let grow_plugin = WasmPlugin::new(
        wasm_manifest("mem-cap-wasm", vec![HookPoint::MessagePublish], 50_000),
        prog,
    )
    .unwrap();
    grow_plugin
        .evaluate(HookPoint::MessagePublish, &req)
        .unwrap();
    assert!(
        grow_plugin.state_get("grow_ok").is_none(),
        "memory.grow(100) must fail under 128 KiB StoreLimits cap"
    );
}

#[test]
fn test_wasm_validation_rejects_wasi_imports_missing_export_and_legacy_dsl() {
    // Disallowed WASI import rejected at install time
    let wasi_wat = r#"
        (module
          (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
          (func (export "on_hook") (param i32) (result i32) (i32.const 0))
        )
    "#;
    assert!(WasmPlugin::from_wat(
        wasm_manifest("bad-wasi", vec![HookPoint::MessagePublish], 10_000),
        wasi_wat
    )
    .is_err());

    // Wrong host function signature rejected at install time via InstancePre
    let bad_sig_wat = r#"
        (module
          (import "env" "allow" (func $allow (param i64)))
          (func (export "on_hook") (param i32) (result i32) (i32.const 0))
        )
    "#;
    assert!(WasmPlugin::from_wat(
        wasm_manifest("bad-sig", vec![HookPoint::MessagePublish], 10_000),
        bad_sig_wat
    )
    .is_err());

    // Leading WAT comments accepted by from_source; runtime trap increments error metrics
    let trap_wat = ";; leading comment\n(module (func (export \"on_hook\") (param i32) (result i32) (unreachable)))";
    let trap_plugin = WasmPlugin::from_source(
        wasm_manifest("trap-wasm", vec![HookPoint::MessagePublish], 10_000),
        trap_wat,
    )
    .unwrap();
    let req = HookRequest::for_hook(HookPoint::MessagePublish);
    let rep = trap_plugin
        .evaluate(HookPoint::MessagePublish, &req)
        .unwrap();
    assert!(rep.trapped);
    assert!(matches!(rep.outcome, HookOutcome::Ignore));

    // Missing on_hook export rejected
    assert!(WasmPlugin::from_wat(
        wasm_manifest("no-export", vec![HookPoint::MessagePublish], 10_000),
        "(module)"
    )
    .is_err());

    // Legacy toy DSL / garbage returns clean InvalidManifest error
    assert!(WasmProgram::from_source("let x = state.incr(\"k\")").is_err());
    assert!(WasmProgram::from_source("").is_err());
}

#[test]
fn test_wasm_pooling_10k_benchmark_and_metrics() {
    let wat_source = r#"
        (module
          (import "env" "get_topic" (func $get_topic (param i32 i32) (result i32)))
          (import "env" "topic_matches" (func $topic_matches (param i32 i32 i32 i32) (result i32)))
          (import "env" "kv_incr" (func $kv_incr (param i32 i32 i64) (result i64)))
          (import "env" "rewrite_topic" (func $rewrite_topic (param i32 i32) (result i32)))
          (import "env" "add_prop" (func $add_prop (param i32 i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0)   "seen")
          (data (i32.const 16)  "factory/+/telemetry")
          (data (i32.const 48)  "alerts/overheat")
          (data (i32.const 96)  "x-pool")
          (data (i32.const 112) "1")
          (func (export "on_hook") (param $hook_id i32) (result i32)
            (local $tlen i32)
            (drop (call $kv_incr (i32.const 0) (i32.const 4) (i64.const 1)))
            (local.set $tlen (call $get_topic (i32.const 256) (i32.const 256)))
            (if (call $topic_matches (i32.const 256) (local.get $tlen) (i32.const 16) (i32.const 19))
              (then
                (drop (call $rewrite_topic (i32.const 48) (i32.const 15)))
                (drop (call $add_prop (i32.const 96) (i32.const 6) (i32.const 112) (i32.const 1)))
              )
            )
            (i32.const 0)
          )
        )
    "#;

    let plugin = WasmPlugin::from_wat(
        wasm_manifest("pool-bench", vec![HookPoint::MessagePublish], 100_000),
        wat_source,
    )
    .unwrap();
    assert!(
        plugin.is_pooling_enabled(),
        "Wasmtime pooling allocator must be active"
    );
    assert!(wasm_pooling_enabled());

    let mut req = HookRequest::for_hook(HookPoint::MessagePublish);
    req.message = Some(HookMessage {
        from: "sensor-01".into(),
        topic: "factory/line7/telemetry".into(),
        payload: br#"{"temp":88.4}"#.to_vec(),
        ..Default::default()
    });

    const ITERATIONS: u64 = 10_000;
    let started = std::time::Instant::now();
    for _ in 0..ITERATIONS {
        let rep = plugin.evaluate(HookPoint::MessagePublish, &req).unwrap();
        assert!(!rep.trapped);
        assert!(matches!(rep.outcome, HookOutcome::Continue { .. }));
    }
    let elapsed = started.elapsed();

    assert_eq!(plugin.state_get_i64("seen"), Some(ITERATIONS as i64));
    let m = plugin.metrics();
    assert_eq!(m.executions, ITERATIONS);
    assert_eq!(m.errors, 0);
    assert_eq!(m.fuel_exhausted, 0);
    assert!(m.total_fuel_consumed > 0);
    assert!(m.pooling_enabled);
    assert!(m.avg_exec_us > 0.0 && m.avg_exec_us.is_finite());

    let wall_avg_us = (elapsed.as_secs_f64() * 1_000_000.0) / (ITERATIONS as f64);
    let ops_per_sec = (ITERATIONS as f64) / elapsed.as_secs_f64().max(1e-9);
    println!(
        "[wasm_pool 10k] pooling={} avg_us/call={:.2} (metrics.avg_exec_us={:.3}) ops/sec={:.0} elapsed={:.3}s",
        m.pooling_enabled,
        wall_avg_us,
        m.avg_exec_us,
        ops_per_sec,
        elapsed.as_secs_f64()
    );

    // Backward-compatible deserialization of legacy metrics payloads without new fields
    let legacy: PluginMetricsView = serde_json::from_str(
        r#"{"executions":5,"errors":0,"fuel_exhausted":0,"total_fuel_consumed":420}"#,
    )
    .unwrap();
    assert_eq!(legacy.executions, 5);
    assert_eq!(legacy.avg_exec_us, 0.0);
    assert!(!legacy.pooling_enabled);
}

#[test]
fn test_wasm_pooling_clean_linear_memory_isolation() {
    // Reads byte at linear memory offset 512 BEFORE writing sentinel 0xAB.
    // Returns 2 (deny) if any prior invocation's memory leaked into this pooled slot.
    let iso_wat = r#"
        (module
          (memory (export "memory") 1)
          (func (export "on_hook") (param i32) (result i32)
            (local $prev i32)
            (local.set $prev (i32.load8_u (i32.const 512)))
            (i32.store8 (i32.const 512) (i32.const 171))
            (if (result i32) (i32.ne (local.get $prev) (i32.const 0))
              (then (i32.const 2))
              (else (i32.const 1))
            )
          )
        )
    "#;
    let plugin = WasmPlugin::from_wat(
        wasm_manifest("iso-pool", vec![HookPoint::ClientAuthorize], 10_000),
        iso_wat,
    )
    .unwrap();
    assert!(plugin.is_pooling_enabled());

    let req = HookRequest::for_hook(HookPoint::ClientAuthorize);
    for iter in 0..64 {
        let rep = plugin.evaluate(HookPoint::ClientAuthorize, &req).unwrap();
        assert!(
            matches!(
                rep.outcome,
                HookOutcome::StopAndReturn {
                    value: crate::types::HookValue::Bool(true)
                }
            ),
            "pooled linear memory leaked across invocation {iter}"
        );
    }
}

#[test]
fn test_wasm_pooling_graceful_fallback_to_on_demand() {
    let mut bad_pool = wasmtime::PoolingAllocationConfig::default();
    bad_pool.max_memory_size(usize::MAX);
    let mut bad_cfg = wasmtime::Config::new();
    bad_cfg.consume_fuel(true);
    bad_cfg.allocation_strategy(wasmtime::InstanceAllocationStrategy::Pooling(bad_pool));

    let shared = super::wasm_pool::init_engine_with_fallback(bad_cfg)
        .expect("impossible pooling config must fall back cleanly to OnDemand");
    assert!(!shared.pooling_enabled);

    let module = wasmtime::Module::new(
        &shared.engine,
        wat::parse_str("(module (func (export \"ok\") (result i32) (i32.const 7)))").unwrap(),
    )
    .unwrap();
    let mut store = wasmtime::Store::new(&shared.engine, ());
    store.set_fuel(1_000).unwrap();
    let inst = wasmtime::Instance::new(&mut store, &module, &[]).unwrap();
    let f = inst.get_typed_func::<(), i32>(&mut store, "ok").unwrap();
    assert_eq!(f.call(&mut store, ()).unwrap(), 7);
}
