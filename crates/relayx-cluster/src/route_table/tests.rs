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
