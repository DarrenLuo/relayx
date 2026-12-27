use super::*;

fn mk_msg(topic: &str, qos: u8, seq: u32) -> ForwardedMessage {
    ForwardedMessage {
        topic: topic.to_string(),
        payload: seq.to_be_bytes().to_vec(),
        qos,
        retain: false,
        sender_node: "node1".into(),
        sender_client_id: Some("c1".into()),
        message_expiry_interval: None,
        content_type: None,
        response_topic: None,
        correlation_data: None,
        user_properties: Vec::new(),
    }
}

#[test]
fn test_topic_sharding_deterministic_and_balanced() {
    let mut counts = [0usize; 4];
    for i in 0..400 {
        let topic = format!("sensors/zone-{}/device-{}", i % 10, i);
        let s1 = topic_shard_index(&topic, 4);
        let s2 = topic_shard_index(&topic, 4);
        assert_eq!(s1, s2);
        assert!(s1 < 4);
        counts[s1] += 1;
    }
    for c in counts {
        assert!(c > 50, "shard distribution unbalanced: {:?}", counts);
    }
}

#[tokio::test]
async fn test_qos12_window_backpressure_and_zero_drop_retransmit() {
    let cfg = TransportConfig {
        data_channels: 4,
        qos0_queue_capacity: 64,
        qos12_high_watermark: 16,
        qos12_max_buffer: 1024,
        qos12_window_messages: 8,
        forward_batch_max: 4,
    };
    let metrics = Arc::new(TransportMetrics::default());
    let shard = Arc::new(DataChannelShard::new(0, cfg, Arc::clone(&metrics)));
    let gen = shard.claim_writer_generation();

    for i in 0..20u32 {
        let outcome = shard.enqueue_sync(mk_msg("orders/1", 1, i));
        assert_ne!(outcome, EnqueueOutcome::Dropped);
    }

    let f1 = shard.next_outbound_frame(gen).await.unwrap();
    let f2 = shard.next_outbound_frame(gen).await.unwrap();
    let (seq1, seq2) = match (f1, f2) {
        (
            ClusterFrame::ForwardReliableBatch {
                seq: s1, msgs: m1, ..
            },
            ClusterFrame::ForwardReliableBatch {
                seq: s2, msgs: m2, ..
            },
        ) => {
            assert_eq!(m1.len(), 4);
            assert_eq!(m2.len(), 4);
            (s1, s2)
        }
        _ => panic!("expected ForwardReliableBatch"),
    };
    assert_eq!((seq1, seq2), (1, 2));
    assert!(shard.is_backpressured());

    let paused = tokio::time::timeout(
        std::time::Duration::from_millis(30),
        shard.next_outbound_frame(gen),
    )
    .await;
    assert!(paused.is_err(), "writer must pause when window is full");

    shard.on_reliable_ack(seq1);
    shard.requeue_inflight_for_retransmit();
    assert_eq!(metrics.qos12_retransmitted.load(Ordering::Relaxed), 4);

    let gen2 = shard.claim_writer_generation();
    let retrans = shard.next_outbound_frame(gen2).await.unwrap();
    match retrans {
        ClusterFrame::ForwardReliableBatch { seq, msgs, .. } => {
            assert_eq!(seq, seq2);
            assert_eq!(msgs.len(), 4);
            assert_eq!(msgs[0].payload, 4u32.to_be_bytes().to_vec());
        }
        _ => panic!("expected retransmitted batch"),
    }

    let mut received_seqs = vec![0u32, 1, 2, 3, 4, 5, 6, 7];
    shard.on_reliable_ack(seq2);
    while received_seqs.len() < 20 {
        let f = shard.next_outbound_frame(gen2).await.unwrap();
        if let ClusterFrame::ForwardReliableBatch { seq, msgs, .. } = f {
            for m in msgs {
                let v = u32::from_be_bytes(m.payload.try_into().unwrap());
                received_seqs.push(v);
            }
            shard.on_reliable_ack(seq);
        }
    }
    let expected: Vec<u32> = (0..20).collect();
    assert_eq!(received_seqs, expected);
    assert_eq!(metrics.qos12_overflow_dropped.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn test_enqueue_async_and_writer_zero_lost_wakeup_stress() {
    let cfg = TransportConfig {
        data_channels: 1,
        qos0_queue_capacity: 64,
        qos12_high_watermark: 4,
        qos12_max_buffer: 128,
        qos12_window_messages: 4,
        forward_batch_max: 2,
    };
    let metrics = Arc::new(TransportMetrics::default());
    let shard = Arc::new(DataChannelShard::new(0, cfg, Arc::clone(&metrics)));
    let gen = shard.claim_writer_generation();

    let mut producers = Vec::new();
    for p in 0..4u32 {
        let s = Arc::clone(&shard);
        producers.push(tokio::spawn(async move {
            for i in 0..50u32 {
                let out = s.enqueue_async(mk_msg("stress/t", 1, p * 100 + i)).await;
                assert_eq!(out, EnqueueOutcome::Enqueued);
            }
        }));
    }

    let s_drain = Arc::clone(&shard);
    let drained = tokio::time::timeout(std::time::Duration::from_secs(5), async move {
        let mut total = 0usize;
        while total < 200 {
            let frame = s_drain.next_outbound_frame(gen).await.unwrap();
            if let ClusterFrame::ForwardReliableBatch { seq, msgs, .. } = frame {
                total += msgs.len();
                s_drain.on_reliable_ack(seq);
            }
        }
        total
    })
    .await
    .expect("lost wakeup deadlock in enqueue_async/next_outbound_frame");
    assert_eq!(drained, 200);

    for h in producers {
        h.await.unwrap();
    }

    let s_idle = Arc::clone(&shard);
    let waiter = tokio::spawn(async move { s_idle.next_outbound_frame(gen).await });
    tokio::task::yield_now().await;
    shard.close();
    let res = tokio::time::timeout(std::time::Duration::from_secs(2), waiter)
        .await
        .expect("close() wakeup lost")
        .unwrap();
    assert!(res.is_none());
}
