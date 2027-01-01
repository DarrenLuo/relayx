use super::*;

fn sample_candidates() -> Vec<String> {
    vec![
        "node-c".to_string(),
        "node-b".to_string(),
        "node-d".to_string(),
    ]
}

#[test]
fn test_shared_dispatch_round_robin_and_sticky() {
    let rt = ClusterRouteTable::new("node-a".to_string());
    let candidates = sample_candidates();

    let p1 = rt
        .pick_shared_node_with_strategy(
            SharedDispatchStrategy::RoundRobin,
            "g1",
            "t/#",
            "t/1",
            Some("c1"),
            &candidates,
        )
        .unwrap();
    let p2 = rt
        .pick_shared_node_with_strategy(
            SharedDispatchStrategy::RoundRobin,
            "g1",
            "t/#",
            "t/1",
            Some("c1"),
            &candidates,
        )
        .unwrap();
    let p3 = rt
        .pick_shared_node_with_strategy(
            SharedDispatchStrategy::RoundRobin,
            "g1",
            "t/#",
            "t/1",
            Some("c1"),
            &candidates,
        )
        .unwrap();
    assert_ne!(p1, p2);
    assert_ne!(p2, p3);

    let s1 = rt
        .pick_shared_node_with_strategy(
            SharedDispatchStrategy::Sticky,
            "g1",
            "t/#",
            "t/1",
            Some("client-42"),
            &candidates,
        )
        .unwrap();
    for _ in 0..5 {
        let again = rt
            .pick_shared_node_with_strategy(
                SharedDispatchStrategy::Sticky,
                "g1",
                "t/#",
                "t/99",
                Some("client-42"),
                &candidates,
            )
            .unwrap();
        assert_eq!(s1, again);
    }
    let reduced: Vec<String> = candidates.iter().filter(|n| **n != s1).cloned().collect();
    let s_after = rt
        .pick_shared_node_with_strategy(
            SharedDispatchStrategy::Sticky,
            "g1",
            "t/#",
            "t/1",
            Some("client-42"),
            &reduced,
        )
        .unwrap();
    assert_ne!(s_after, s1);
}

#[test]
fn test_shared_dispatch_hash_local_and_random() {
    let rt = ClusterRouteTable::new("node-a".to_string());
    let candidates = sample_candidates();

    let hc1 = rt
        .pick_shared_node_with_strategy(
            SharedDispatchStrategy::HashClientId,
            "g1",
            "t/#",
            "t/a",
            Some("sensor-1"),
            &candidates,
        )
        .unwrap();
    let hc2 = rt
        .pick_shared_node_with_strategy(
            SharedDispatchStrategy::HashClientId,
            "g1",
            "t/#",
            "t/b",
            Some("sensor-1"),
            &candidates,
        )
        .unwrap();
    assert_eq!(hc1, hc2);

    let ht1 = rt
        .pick_shared_node_with_strategy(
            SharedDispatchStrategy::HashTopic,
            "g1",
            "t/#",
            "t/fixed",
            Some("c1"),
            &candidates,
        )
        .unwrap();
    let ht2 = rt
        .pick_shared_node_with_strategy(
            SharedDispatchStrategy::HashTopic,
            "g1",
            "t/#",
            "t/fixed",
            Some("c2"),
            &candidates,
        )
        .unwrap();
    assert_eq!(ht1, ht2);

    assert!(rt
        .pick_shared_node_with_strategy(
            SharedDispatchStrategy::Local,
            "g-local",
            "work/a",
            "work/a",
            Some("c1"),
            &candidates,
        )
        .is_some());
    rt.on_local_subscribe("$share/g-local/work/a");
    assert!(rt
        .pick_shared_node_with_strategy(
            SharedDispatchStrategy::Local,
            "g-local",
            "work/a",
            "work/a",
            Some("c1"),
            &candidates,
        )
        .is_none());

    for _ in 0..20 {
        let r = rt
            .pick_shared_node_with_strategy(
                SharedDispatchStrategy::Random,
                "g1",
                "t/#",
                "t/1",
                None,
                &candidates,
            )
            .unwrap();
        assert!(candidates.contains(&r));
    }
}

#[test]
fn replace_snapshot_keeps_only_live_local_and_current_remote_routes() {
    let table = ClusterRouteTable::new("a".into());
    table.on_local_subscribe("local/#");
    table.on_local_subscribe("$share/local/jobs");
    table.apply_snapshot(&ClusterSnapshot {
        routes: vec![
            ("stale".into(), vec!["a".into(), "b".into()]),
            ("old/#".into(), vec!["c".into()]),
        ],
        shared_routes: vec![
            ("old".into(), "jobs".into(), vec!["c".into()]),
            ("old".into(), "+".into(), vec!["b".into()]),
        ],
        ..Default::default()
    });
    table.apply_snapshot(&ClusterSnapshot {
        routes: vec![("local/#".into(), vec!["new".into()])],
        ..Default::default()
    });
    assert!(table.match_remote("old/x").is_none());
    assert!(table.match_remote("stale").is_none());
    assert!(table.match_remote("jobs").is_none());
    assert_eq!(table.match_remote("local/1").unwrap().target_nodes, ["new"]);
    table.clear_remote_routes();
    assert!(!table.has_remote_routes());
    assert_eq!(table.list_routes(), vec![("local/#".into(), "a".into())]);
    assert!(table.has_local_shared_member("local", "jobs"));
    assert_eq!(table.local_route_ops().len(), 2);
}

#[test]
fn unified_candidates_include_local_exactly_once_for_all_strategies() {
    use SharedDispatchStrategy::*;
    let table = ClusterRouteTable::new("a".into());
    table.apply_snapshot(&ClusterSnapshot {
        shared_routes: vec![("g".into(), "jobs/#".into(), vec!["b".into()])],
        ..Default::default()
    });
    let local = vec![("g".into(), "jobs/#".into()), ("g".into(), "jobs/+".into())];
    let mut routes = table.match_with_local_shared("jobs/1", local).shared_groups;
    routes.sort();
    assert_eq!(routes.len(), 2);
    assert_eq!(routes[1].2, ["a"]);
    let nodes = &routes[0].2;
    assert_eq!(nodes, &["b", "a"]);
    let pick = |strategy, topic| {
        table
            .pick_shared_node_with_strategy(strategy, "g", "jobs/#", topic, Some("sender"), nodes)
            .unwrap()
    };
    for strategy in [RoundRobin, RoundRobinPerGroup] {
        assert_eq!(pick(strategy, "jobs/1"), "a");
        assert_eq!(pick(strategy, "jobs/1"), "b");
    }
    assert_eq!(pick(Local, "jobs/1"), "a");
    assert_eq!(pick(Sticky, "jobs/1"), pick(Sticky, "jobs/2"));
    assert_eq!(pick(HashClientId, "jobs/1"), pick(HashClientId, "jobs/2"));
    assert_ne!(pick(HashTopic, "jobs/1"), pick(HashTopic, "jobs/2"));
    assert!(nodes.contains(&pick(Random, "jobs/1")));
}

#[test]
fn pages_count_unique_regular_routes_through_snapshot_and_purge() {
    let table = ClusterRouteTable::new("local".into());
    assert!(table.is_empty());
    table.on_local_subscribe("z");
    let route = RlogEntry::RouteAdd {
        filter: "a".into(),
        node_id: "peer".into(),
    };
    table.apply_entry(&route);
    table.apply_entry(&route);
    assert_eq!(table.len(), 2);
    table.apply_entry(&RlogEntry::RouteDel {
        filter: "a".into(),
        node_id: "peer".into(),
    });
    assert_eq!(table.len(), 1);
    table.apply_snapshot(&ClusterSnapshot {
        routes: vec![
            ("b".into(), vec!["p".into()]),
            ("a".into(), vec!["q".into(), "p".into()]),
        ],
        ..Default::default()
    });
    let all = table.list_routes();
    assert_eq!(table.len(), 4);
    assert_eq!(all.len(), 4);
    assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
    for offset in 0..=5 {
        for limit in [0, 1, 3, usize::MAX] {
            let expected = all
                .iter()
                .skip(offset)
                .take(limit)
                .cloned()
                .collect::<Vec<_>>();
            assert_eq!(table.list_routes_page(offset, limit), (expected, 4));
        }
    }
    table.apply_entry(&RlogEntry::PurgeNode("p".into()));
    assert_eq!(table.len(), 2);
    table.clear_remote_routes();
    assert_eq!(table.len(), 1);
    table.on_local_unsubscribe("z");
    assert!(table.is_empty());
}

#[test]
fn last_shared_member_releases_group_cursor() {
    let table = ClusterRouteTable::new("a".into());
    table.on_local_subscribe("$share/g/t");
    table.pick_shared_node_with_strategy(
        SharedDispatchStrategy::RoundRobinPerGroup,
        "g",
        "t",
        "t",
        None,
        &["a".into()],
    );
    assert_eq!(table.shared_group_cursors.len(), 1);
    table.on_local_unsubscribe("$share/g/t");
    assert!(table.shared_group_cursors.is_empty());
}
