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
        ..Default::default()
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
            for m in Arc::unwrap_or_clone(msgs) {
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
        ..Default::default()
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

fn test_shard() -> DataChannelShard {
    DataChannelShard::new(0, TransportConfig::default(), Arc::default())
}

#[test]
fn wire_sizes_include_all_properties() {
    let mut msg = mk_msg("unicode/room", 1, 1);
    msg.message_expiry_interval = Some(100);
    msg.content_type = Some("application/json".into());
    msg.response_topic = Some("reply".into());
    msg.correlation_data = Some(vec![3, 4, 5]);
    msg.user_properties = vec![("key".into(), "value".into())];
    let bytes = message_bytes(&msg);
    let reliable = ClusterFrame::ForwardReliableBatch {
        channel_id: 1,
        seq: 7,
        msgs: Arc::new(vec![msg.clone()]),
    };
    assert_eq!(
        bincode::serialize(&reliable).unwrap().len(),
        RELIABLE_HEADER + bytes
    );
    assert_eq!(
        bincode::serialize(&ClusterFrame::ForwardBatch(vec![msg]))
            .unwrap()
            .len(),
        QOS0_HEADER + bytes
    );
}

#[tokio::test]
async fn bounded_batches_and_oversized_singletons() {
    let s = test_shard();
    let gen = s.claim_writer_generation();
    for qos in [0, 1] {
        let mut msg = mk_msg("wide", qos, 0);
        msg.payload = vec![0; MAX_FRAME_BYTES];
        assert_eq!(s.enqueue_async(msg).await, EnqueueOutcome::Dropped);
        for size in [
            MAX_BATCH_BYTES / 2,
            MAX_BATCH_BYTES / 2,
            MAX_BATCH_BYTES + 1,
        ] {
            let mut msg = mk_msg("wide", qos, 1);
            msg.payload = vec![1; size];
            assert_eq!(s.enqueue_sync(msg), EnqueueOutcome::Enqueued);
        }
        for _ in 0..3 {
            match s.next_outbound_frame(gen).await.unwrap() {
                ClusterFrame::ForwardReliableBatch { msgs, seq, .. } => {
                    assert_eq!(msgs.len(), 1);
                    s.on_reliable_ack(seq);
                }
                ClusterFrame::ForwardBatch(msgs) => assert_eq!(msgs.len(), 1),
                _ => panic!("unexpected batch"),
            }
        }
    }
    assert_eq!(s.metrics.qos0_dropped.load(Ordering::Relaxed), 1);
    assert_eq!(s.metrics.qos12_overflow_dropped.load(Ordering::Relaxed), 1);
}

#[test]
fn writer_cancellation_is_ready_on_first_poll_after_handoff() {
    use std::future::Future;
    use std::task::{Context, Waker};

    let shard = test_shard();
    let first = shard.claim_writer_generation();
    let registered = shard.writer_cancelled(first);
    let unpolled = shard.writer_cancelled(first);
    tokio::pin!(registered, unpolled);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(registered.as_mut().poll(&mut cx).is_pending());

    // Replace the writer between polls, without a timer or executor scheduling race.
    let second = shard.claim_writer_generation();
    assert!(registered.poll(&mut cx).is_ready());
    assert!(unpolled.poll(&mut cx).is_ready());

    let closing = shard.writer_cancelled(second);
    tokio::pin!(closing);
    assert!(closing.as_mut().poll(&mut cx).is_pending());
    shard.close();
    assert!(closing.poll(&mut cx).is_ready());
}

#[test]
fn regression_dispatch_releases_receive_sequence_before_callbacks() {
    let shard = test_shard();
    let gen = shard.claim_writer_generation();
    let ack = shard.deliver_reliable(Some(gen), 1, || {
        assert_eq!(*shard.last_recv_reliable_seq.try_lock().unwrap(), 1);
        let next = shard.claim_writer_generation();
        assert_eq!(shard.deliver_reliable(Some(next), 1, || panic!()), Some(0));
        assert_eq!(shard.deliver_reliable(Some(next), 2, || panic!()), Some(0));
    });
    assert_eq!(ack, Some(1));
    assert_eq!(shard.deliver_reliable(None, 1, || panic!()), Some(1));
    assert!(shard.accept_inbound_reliable_seq(2));
}

#[tokio::test]
async fn generation_claim_requeues_before_stale_writer_exits() {
    let mut s = test_shard();
    s.config.forward_batch_max = 1;
    let first = s.claim_writer_generation();
    for i in 1..=4 {
        s.enqueue_sync(mk_msg("ordered", 2, i));
        s.next_outbound_frame(first).await.unwrap();
    }
    let second = s.claim_writer_generation();
    s.writer_cancelled(first).await;
    assert!(s.next_outbound_frame(first).await.is_none());
    s.next_outbound_frame(second).await.unwrap();
    s.release_writer(first);
    s.ack_for_writer(Some(first), 1);
    assert_eq!(s.reliable_depth(), (0, 1));
    let third = s.claim_writer_generation();
    s.release_writer(second);
    for want in 1..=4 {
        let frame = s.next_outbound_frame(third).await.unwrap();
        assert!(matches!(frame, ClusterFrame::ForwardReliableBatch { seq, .. } if seq == want));
    }
    assert_eq!(s.deliver_reliable(Some(second), 1, || panic!()), None);
    assert_eq!(s.deliver_reliable(Some(third), 2, || panic!()), Some(0));
    assert!(s.accept_inbound_reliable_seq(1));
    assert!(!s.accept_inbound_reliable_seq(1));
    assert!(s.accept_inbound_reliable_seq(2));
    assert!(!s.accept_inbound_reliable_seq(4));
}

#[tokio::test]
async fn retry_split_preserves_order_and_waits_for_full_credit() {
    let mut s = test_shard();
    s.config.forward_batch_max = 2;
    s.config.qos12_window_messages = 3;
    let gen = s.claim_writer_generation();
    {
        let mut st = s.reliable.lock();
        for (seq, count) in [(1, 2), (2, 4), (3, 1)] {
            st.retransmit_bytes += count as usize * message_bytes(&mk_msg("r", 1, 0));
            st.retransmit_msgs += count as usize;
            st.retransmit.push_back(InFlightBatch {
                seq,
                msgs: Arc::new((0..count).map(|n| mk_msg("r", 1, n)).collect()),
            });
        }
        st.next_seq = 4;
    }
    for (seq, count) in [(1, 2), (2, 2), (3, 2), (4, 1)] {
        let frame = s.next_outbound_frame(gen).await.unwrap();
        assert!(
            matches!(frame, ClusterFrame::ForwardReliableBatch {seq: n, msgs, ..} if n == seq && msgs.len() == count)
        );
        if seq < 3 {
            let mut st = s.reliable.lock();
            assert!(s.try_pop_reliable_frame(&mut st, 2, 3).1);
            drop(st);
        }
        s.on_reliable_ack(seq);
    }
}

#[tokio::test]
async fn shared_forward_limits_and_fifo() {
    let pool = ShardedPeerPool::new(&TransportConfig::default(), Arc::default());
    let frame = |seq, size| {
        let mut msg = mk_msg("share", 1, seq);
        msg.payload.resize(size, 0);
        ClusterFrame::SharedForward {
            group: "group".into(),
            filter: "#".into(),
            msg,
        }
    };
    assert_eq!(
        pool.enqueue_shared(frame(0, MAX_SHARED_BYTES)),
        EnqueueOutcome::Dropped
    );
    for seq in 0..MAX_SHARED_ITEMS {
        assert_eq!(
            pool.enqueue_shared(frame(seq as u32, 4)),
            EnqueueOutcome::Enqueued
        );
    }
    assert_eq!(pool.enqueue_shared(frame(9, 4)), EnqueueOutcome::Dropped);
    assert_eq!(pool.metrics.shared_dropped.load(Ordering::Relaxed), 2);
    for seq in 0..MAX_SHARED_ITEMS as u32 {
        let Some(ClusterFrame::SharedForward { msg, .. }) = pool.next_shared().await else {
            panic!()
        };
        assert_eq!(msg.payload, seq.to_be_bytes());
    }
    pool.close_all();
    assert!(pool.next_shared().await.is_none());
}

#[tokio::test]
async fn byte_limits_cover_retries_and_allow_one_large_frame() {
    let msg = mk_msg("b", 1, 1);
    let size = message_bytes(&msg);
    let cfg = TransportConfig {
        qos0_max_bytes: size,
        qos12_high_watermark_bytes: size - 1,
        qos12_max_buffer_bytes: size,
        ..Default::default()
    };
    let s = DataChannelShard::new(0, cfg, Arc::default());
    let gen = s.claim_writer_generation();
    assert_eq!(s.enqueue_sync(mk_msg("b", 0, 1)), EnqueueOutcome::Enqueued);
    assert_eq!(s.enqueue_sync(mk_msg("b", 0, 2)), EnqueueOutcome::Dropped);
    s.next_outbound_frame(gen).await.unwrap();
    assert_eq!(s.qos0.lock().qos0_bytes, 0);
    assert_eq!(s.enqueue_async(msg.clone()).await, EnqueueOutcome::Enqueued);
    assert!(s.is_backpressured());
    let Some(ClusterFrame::ForwardReliableBatch { msgs, .. }) = s.next_outbound_frame(gen).await
    else {
        panic!()
    };
    assert_eq!(s.reliable.lock().in_flight_bytes, size);
    s.requeue_inflight_for_retransmit();
    assert_eq!(s.reliable.lock().retransmit_bytes, size);
    assert_eq!(s.enqueue_sync(msg.clone()), EnqueueOutcome::Dropped);
    let Some(ClusterFrame::ForwardReliableBatch {
        msgs: retry, seq, ..
    }) = s.next_outbound_frame(gen).await
    else {
        panic!()
    };
    assert!(Arc::ptr_eq(&msgs, &retry));
    let next = s.enqueue_async(msg);
    tokio::pin!(next);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(5), &mut next)
            .await
            .is_err()
    );
    s.on_reliable_ack(seq);
    assert_eq!(s.reliable.lock().bytes(), 0);
    assert_eq!(next.await, EnqueueOutcome::Enqueued);
    s.close();
    assert_eq!(s.reliable.lock().bytes(), 0);
    assert_eq!(s.enqueue_sync(mk_msg("b", 1, 3)), EnqueueOutcome::Dropped);
}
