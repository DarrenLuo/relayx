use super::*;
use crate::types::{HookAuthzAction, HookClientInfo, HookMessage};

fn sample_manifest(name: &str, hooks: Vec<HookPoint>, max_fuel: u64) -> PluginManifest {
    PluginManifest {
        name: name.to_string(),
        version: "1.0.0".to_string(),
        description: "Test sandboxed plugin".to_string(),
        authors: vec!["relayx".to_string()],
        hooks,
        topics: Vec::new(),
        priority: priority::HIGH,
        max_fuel,
    }
}

struct ReloadPlugin {
    manifest: PluginManifest,
    fail_start: bool,
    stops: AtomicUsize,
}

impl ReloadPlugin {
    fn new(version: &str, fail_start: bool) -> Arc<Self> {
        let mut manifest = sample_manifest("replacement", vec![HookPoint::MessagePublish; 2], 5000);
        manifest.version = version.to_owned();
        Arc::new(Self {
            manifest,
            fail_start,
            stops: AtomicUsize::new(0),
        })
    }
}

#[async_trait]
impl EmqxPlugin for ReloadPlugin {
    fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }

    fn on_start(&self) -> Result<(), PluginError> {
        if self.fail_start {
            return Err(PluginError::LifecycleFailed("start failed".into()));
        }
        Ok(())
    }

    fn on_stop(&self) -> Result<(), PluginError> {
        self.stops.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn on_hook(&self, _: HookPoint, request: &HookRequest) -> HookOutcome {
        let mut message = request.message.clone().unwrap();
        message
            .payload
            .extend_from_slice(self.manifest.version.as_bytes());
        HookOutcome::Continue {
            value: crate::types::HookValue::Message(message),
        }
    }
}

#[tokio::test]
async fn failed_reload_keeps_running_plugin_and_all_hooks() {
    let hooks = Arc::new(ExHookManager::default());
    let manager = PluginManager::new(hooks.clone());
    let old = ReloadPlugin::new("A", false);
    manager.install(old.clone()).unwrap();
    manager.start("replacement").unwrap();
    let error = manager
        .reload("replacement", ReloadPlugin::new("B", true))
        .unwrap_err();
    assert!(matches!(error, PluginError::LifecycleFailed(_)));
    assert_eq!(old.stops.load(Ordering::SeqCst), 0);
    assert_eq!(manager.active_plugin_count(), 1);
    let view = manager.get("replacement").unwrap();
    assert_eq!(view.version, "A");
    assert_eq!(view.status, PluginStatus::Running);
    assert_eq!(
        hooks
            .on_message_publish(HookMessage::default())
            .await
            .unwrap()
            .payload,
        b"AA"
    );
    manager
        .reload("replacement", ReloadPlugin::new("B", false))
        .unwrap();
    assert_eq!(old.stops.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn concurrent_execution_sees_only_complete_reload_snapshots() {
    let hooks = Arc::new(ExHookManager::default());
    let manager = PluginManager::new(hooks.clone());
    manager.install(ReloadPlugin::new("A", false)).unwrap();
    manager.start("replacement").unwrap();
    let start = Arc::new(std::sync::Barrier::new(2));
    let ready = start.clone();
    let writer = std::thread::spawn(move || {
        ready.wait();
        for version in ["B", "A"].into_iter().cycle().take(1000) {
            manager
                .reload("replacement", ReloadPlugin::new(version, false))
                .unwrap();
        }
    });
    start.wait();
    for _ in 0..1000 {
        let request = HookRequest {
            message: Some(HookMessage::default()),
            ..Default::default()
        };
        let result = hooks.run_hook(HookPoint::MessagePublish, request).await;
        assert_eq!(result.executed_count, 2);
        let payload = result.message.unwrap().payload;
        assert!(payload == b"AA" || payload == b"BB");
    }
    writer.join().unwrap();
}

#[tokio::test]
async fn test_plugin_lifecycle_fast_path_and_reload() {
    let exhook = Arc::new(ExHookManager::new("node1"));
    let pm = PluginManager::new(Arc::clone(&exhook));

    assert!(!pm.has_active_plugins());
    assert!(!exhook.has_any_hooks());

    let manifest = sample_manifest("topic-rewriter", vec![HookPoint::MessagePublish], 5_000);
    let script_v1 = SandboxScript {
        rules: vec![SandboxRule {
            name: "rewrite-sensors".into(),
            hooks: vec![HookPoint::MessagePublish],
            conditions: vec![RuleCondition {
                field: MatchField::Topic,
                op: MatchOp::TopicFilter("raw/#".into()),
            }],
            actions: vec![
                ScriptAction::PrefixTopic {
                    prefix: "v1/".into(),
                },
                ScriptAction::AddUserProperty {
                    key: "x-plugin".into(),
                    value: "v1".into(),
                },
            ],
            stop_on_match: false,
        }],
        max_fuel: None,
    };

    let installed = pm.install_script(manifest.clone(), script_v1).unwrap();
    assert_eq!(installed.status, PluginStatus::Installed);
    assert!(!pm.has_active_plugins());
    assert!(!exhook.has_hook(HookPoint::MessagePublish));

    // Double install must fail
    assert!(matches!(
        pm.install_script(manifest.clone(), SandboxScript::default()),
        Err(PluginError::AlreadyInstalled(_))
    ));

    // Start plugin -> fast-path flags flip to true
    let started = pm.start("topic-rewriter").unwrap();
    assert_eq!(started.status, PluginStatus::Running);
    assert!(pm.has_active_plugins());
    assert!(exhook.has_hook(HookPoint::MessagePublish));

    let msg = HookMessage {
        topic: "raw/temp".into(),
        payload: b"22.5".to_vec(),
        ..Default::default()
    };
    let out = exhook.on_message_publish(msg).await.unwrap();
    assert_eq!(out.topic, "v1/raw/temp");
    assert_eq!(out.headers.get("x-plugin").map(String::as_str), Some("v1"));

    // Hot-reload to v2 while running -> preserves Running state & applies new actions immediately
    let mut manifest_v2 = manifest.clone();
    manifest_v2.version = "2.0.0".into();
    let script_v2 = SandboxScript {
        rules: vec![SandboxRule {
            name: "rewrite-v2".into(),
            hooks: vec![HookPoint::MessagePublish],
            conditions: vec![RuleCondition {
                field: MatchField::Topic,
                op: MatchOp::Prefix("raw/".into()),
            }],
            actions: vec![
                ScriptAction::RewriteTopic {
                    topic: "v2/normalized".into(),
                },
                ScriptAction::SetPayload {
                    payload: "ok-v2".into(),
                },
            ],
            stop_on_match: true,
        }],
        max_fuel: None,
    };
    let reloaded = pm.reload_script(manifest_v2, script_v2).unwrap();
    assert_eq!(reloaded.status, PluginStatus::Running);
    assert_eq!(reloaded.version, "2.0.0");

    let out2 = exhook
        .on_message_publish(HookMessage {
            topic: "raw/temp".into(),
            payload: b"old".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(out2.topic, "v2/normalized");
    assert_eq!(out2.payload, b"ok-v2");

    assert_eq!(pm.list().len(), 1);
    assert!(pm.get("topic-rewriter").is_some());

    // Stop -> detaches hooks and restores 0-overhead fast path
    let stopped = pm.stop("topic-rewriter").unwrap();
    assert_eq!(stopped.status, PluginStatus::Stopped);
    assert!(!pm.has_active_plugins());
    assert!(!exhook.has_hook(HookPoint::MessagePublish));

    // Uninstall removes plugin cleanly
    pm.uninstall("topic-rewriter").unwrap();
    assert!(pm.list().is_empty());
    assert!(pm.get("topic-rewriter").is_none());
}

fn security_policy_script() -> SandboxScript {
    SandboxScript {
        rules: vec![
            SandboxRule {
                name: "deny-banned-client".into(),
                hooks: vec![HookPoint::ClientAuthenticate],
                conditions: vec![RuleCondition {
                    field: MatchField::ClientId,
                    op: MatchOp::Prefix("banned-".into()),
                }],
                actions: vec![ScriptAction::Deny],
                stop_on_match: true,
            },
            SandboxRule {
                name: "allow-good-user".into(),
                hooks: vec![HookPoint::ClientAuthenticate],
                conditions: vec![RuleCondition {
                    field: MatchField::Username,
                    op: MatchOp::Equals("alice".into()),
                }],
                actions: vec![ScriptAction::Allow],
                stop_on_match: true,
            },
            SandboxRule {
                name: "deny-admin-sub".into(),
                hooks: vec![HookPoint::ClientAuthorize],
                conditions: vec![RuleCondition {
                    field: MatchField::Topic,
                    op: MatchOp::TopicFilter("admin/#".into()),
                }],
                actions: vec![ScriptAction::Deny],
                stop_on_match: true,
            },
            SandboxRule {
                name: "drop-spam".into(),
                hooks: vec![HookPoint::MessagePublish],
                conditions: vec![RuleCondition {
                    field: MatchField::Payload,
                    op: MatchOp::Contains("SPAM".into()),
                }],
                actions: vec![ScriptAction::Drop],
                stop_on_match: true,
            },
        ],
        max_fuel: None,
    }
}

fn heavy_no_match_script(rule_count: usize) -> SandboxScript {
    let rules = (0..rule_count)
        .map(|idx| SandboxRule {
            name: format!("rule-{}", idx),
            hooks: vec![HookPoint::MessagePublish],
            conditions: vec![RuleCondition {
                field: MatchField::Topic,
                op: MatchOp::Equals("never/matches".into()),
            }],
            actions: vec![ScriptAction::Drop],
            stop_on_match: false,
        })
        .collect();
    SandboxScript {
        rules,
        max_fuel: None,
    }
}

#[tokio::test]
async fn test_sandbox_auth_drop_policy() {
    let exhook = Arc::new(ExHookManager::new("node1"));
    let pm = PluginManager::new(Arc::clone(&exhook));

    let policy_manifest = sample_manifest(
        "security-policy",
        vec![
            HookPoint::ClientAuthenticate,
            HookPoint::ClientAuthorize,
            HookPoint::MessagePublish,
        ],
        2_000,
    );
    pm.install_script(policy_manifest, security_policy_script())
        .unwrap();
    pm.start("security-policy").unwrap();

    assert_eq!(
        exhook
            .on_client_authenticate(HookClientInfo {
                clientid: "banned-123".into(),
                username: "alice".into(),
                ..Default::default()
            })
            .await,
        Some(false)
    );
    assert_eq!(
        exhook
            .on_client_authenticate(HookClientInfo {
                clientid: "dev-1".into(),
                username: "alice".into(),
                ..Default::default()
            })
            .await,
        Some(true)
    );
    assert_eq!(
        exhook
            .on_client_authorize(
                HookClientInfo {
                    clientid: "dev-1".into(),
                    ..Default::default()
                },
                HookAuthzAction::Subscribe,
                "admin/secrets"
            )
            .await,
        Some(false)
    );
    assert!(exhook
        .on_message_publish(HookMessage {
            topic: "chat/1".into(),
            payload: b"hello SPAM world".to_vec(),
            ..Default::default()
        })
        .await
        .is_none());
}

#[tokio::test]
async fn test_sandbox_fuel_limit_dos_protection() {
    let exhook = Arc::new(ExHookManager::new("node1"));
    let pm = PluginManager::new(Arc::clone(&exhook));

    let heavy_manifest = sample_manifest("fuel-capped", vec![HookPoint::MessagePublish], 5);
    let heavy_script = heavy_no_match_script(64);
    let heavy = SandboxedScriptPlugin::new(heavy_manifest.clone(), heavy_script.clone()).unwrap();
    let mut req = HookRequest::for_hook(HookPoint::MessagePublish);
    req.message = Some(HookMessage {
        topic: "sensors/1".into(),
        payload: b"ok".to_vec(),
        ..Default::default()
    });
    let err = heavy
        .evaluate(HookPoint::MessagePublish, &req)
        .expect_err("script exceeding max_fuel must halt with FuelExhausted");
    assert_eq!(err.limit, 5);
    assert_eq!(err.consumed, 5);

    pm.install_script(heavy_manifest, heavy_script).unwrap();
    pm.start("fuel-capped").unwrap();
    let safe_out = exhook
        .on_message_publish(HookMessage {
            topic: "sensors/1".into(),
            payload: b"keep".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(safe_out.payload, b"keep");

    let view = pm.get("fuel-capped").unwrap();
    assert_eq!(view.metrics.executions, 1);
    assert_eq!(view.metrics.fuel_exhausted, 1);
    assert_eq!(view.metrics.errors, 1);
}

#[tokio::test]
async fn test_plugin_uninstall_start_race_pre_fuel_payload_and_topic_validation() {
    // 1. Invalid RewriteTopic / PrefixTopic rejected statically at install time
    let bad_manifest = sample_manifest("bad-topic-plugin", vec![HookPoint::MessagePublish], 100);
    for bad_action in [
        ScriptAction::RewriteTopic {
            topic: "sensors/+/evil".into(),
        },
        ScriptAction::RewriteTopic {
            topic: String::new(),
        },
        ScriptAction::RewriteTopic {
            topic: "bad\0topic".into(),
        },
        ScriptAction::PrefixTopic {
            prefix: "bad#/".into(),
        },
    ] {
        let bad_script = SandboxScript {
            rules: vec![SandboxRule {
                name: "bad".into(),
                hooks: vec![HookPoint::MessagePublish],
                conditions: vec![],
                actions: vec![bad_action],
                stop_on_match: true,
            }],
            max_fuel: None,
        };
        assert!(SandboxedScriptPlugin::new(bad_manifest.clone(), bad_script).is_err());
    }

    // 2. Fuel check charges raw payload bytes BEFORE UTF-8 lossy conversion
    let payload_plugin = SandboxedScriptPlugin::new(
        sample_manifest("payload-guard", vec![HookPoint::MessagePublish], 10),
        SandboxScript {
            rules: vec![SandboxRule {
                name: "scan".into(),
                hooks: vec![HookPoint::MessagePublish],
                conditions: vec![RuleCondition {
                    field: MatchField::Payload,
                    op: MatchOp::Contains("needle".into()),
                }],
                actions: vec![ScriptAction::Drop],
                stop_on_match: true,
            }],
            max_fuel: None,
        },
    )
    .unwrap();
    let mut big_req = HookRequest::for_hook(HookPoint::MessagePublish);
    big_req.message = Some(HookMessage {
        topic: "bin/1".into(),
        payload: vec![0xFFu8; 64 * 1024], // invalid UTF-8 binary blob > fuel cap
        ..Default::default()
    });
    assert!(payload_plugin
        .evaluate(HookPoint::MessagePublish, &big_req)
        .is_err());

    // 3. Concurrent start() vs uninstall() race must never leak hooks or active_count
    let exhook = Arc::new(ExHookManager::new("race-node"));
    let pm = Arc::new(PluginManager::new(Arc::clone(&exhook)));
    for iter in 0..32 {
        let name = format!("race-plugin-{}", iter);
        let manifest = sample_manifest(&name, vec![HookPoint::MessagePublish], 500);
        pm.install_script(manifest, SandboxScript::default())
            .unwrap();

        let pm1 = Arc::clone(&pm);
        let pm2 = Arc::clone(&pm);
        let n1 = name.clone();
        let n2 = name.clone();
        let t1 = tokio::spawn(async move {
            let _ = pm1.start(&n1);
        });
        let t2 = tokio::spawn(async move {
            let _ = pm2.uninstall(&n2);
        });
        let _ = tokio::join!(t1, t2);
        assert_eq!(pm.active_plugin_count(), 0);
        assert!(!exhook.has_any_hooks());
    }
}

#[tokio::test]
async fn script_properties_are_visible_to_subsequent_rules_without_a_message() {
    let hooks = Arc::new(ExHookManager::default());
    let manager = PluginManager::new(hooks.clone());
    let hook = HookPoint::ClientConnect;
    let script = SandboxScript {
        rules: [("original", "first"), ("first", "second")]
            .into_iter()
            .map(|(key, next)| SandboxRule {
                name: next.into(),
                hooks: vec![],
                conditions: vec![RuleCondition {
                    field: MatchField::Header(key.into()),
                    op: MatchOp::Equals("visible".into()),
                }],
                actions: vec![ScriptAction::AddUserProperty {
                    key: next.into(),
                    value: "visible".into(),
                }],
                stop_on_match: false,
            })
            .collect(),
        max_fuel: None,
    };
    manager
        .install_script(sample_manifest("props", vec![hook], 1000), script)
        .unwrap();
    manager.start("props").unwrap();
    let mut request = HookRequest::for_hook(hook);
    request.props.insert("original".into(), "visible".into());
    let result = hooks.run_hook(hook, request).await;
    assert!(result.message.is_none());
    for name in ["original", "first", "second"] {
        assert_eq!(result.props[name], "visible");
    }
}

#[cfg(not(feature = "wasm"))]
#[test]
fn wasm_runtime_requires_feature() {
    let manifest = sample_manifest("wasm", vec![HookPoint::MessagePublish], 5000);
    let program = WasmProgram::from_wat("(module)");
    assert!(!wasm_pooling_enabled());
    for error in [
        WasmProgram::from_source("(module)").err(),
        program.resolve_wasm_bytes(manifest.max_fuel).err(),
        WasmPlugin::new(manifest.clone(), program).err(),
        WasmPlugin::from_source(manifest.clone(), "(module)").err(),
        WasmPlugin::from_wat(manifest.clone(), "(module)").err(),
        WasmPlugin::from_wasm_bytes(manifest, b"\0asm").err(),
    ] {
        assert!(matches!(error, Some(PluginError::InvalidManifest(message))
            if message == "WebAssembly plugin runtime requires the `wasm` feature of `relayx-exhook`"));
    }
}
