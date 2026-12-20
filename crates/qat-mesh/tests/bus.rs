use std::collections::BTreeSet;
use std::time::Duration;

use qat_mesh::{archived_frame, decode_frame, LocalBus};
use tokio::sync::broadcast::error::RecvError;
use tokio::time::timeout;

const RECV_TIMEOUT: Duration = Duration::from_secs(2);

#[tokio::test]
async fn broadcast_delivers_rkyv_frames_to_all_subscribers() {
    let bus = LocalBus::new(16);
    assert_eq!(bus.next_sequence(), 1);
    let mut first = bus.subscribe();
    let mut second = bus.subscribe();

    let sequence = bus.publish("qat/telemetry", b"alpha").expect("publish");
    assert_eq!(sequence, 1);
    assert_eq!(bus.next_sequence(), 2);

    let first_wire = timeout(RECV_TIMEOUT, first.recv())
        .await
        .expect("first subscriber receives in time")
        .expect("first subscriber receives");
    let second_wire = timeout(RECV_TIMEOUT, second.recv())
        .await
        .expect("second subscriber receives in time")
        .expect("second subscriber receives");
    assert_eq!(first_wire, second_wire);

    let frame = decode_frame(&first_wire).expect("bus frame decodes");
    assert_eq!(frame.topic, "qat/telemetry");
    assert_eq!(frame.sequence, sequence);
    assert_eq!(frame.payload, b"alpha");
    assert!(frame.timestamp_us > 0);
    assert_eq!(
        archived_frame(&first_wire)
            .expect("bus frame archives")
            .payload(),
        b"alpha"
    );

    // A subscriber created after the first publish only sees later frames.
    let mut late = bus.subscribe();
    let sequence_two = bus.publish("qat/alerts", b"beta").expect("publish");
    assert_eq!(sequence_two, 2);
    assert_eq!(bus.next_sequence(), 3);

    let late_wire = timeout(RECV_TIMEOUT, late.recv())
        .await
        .expect("late subscriber receives in time")
        .expect("late subscriber receives");
    let late_frame = decode_frame(&late_wire).expect("late frame decodes");
    assert_eq!(late_frame.topic, "qat/alerts");
    assert_eq!(late_frame.sequence, 2);
    assert_eq!(late_frame.payload, b"beta");

    let first_wire_two = timeout(RECV_TIMEOUT, first.recv())
        .await
        .expect("first subscriber receives the second frame in time")
        .expect("first subscriber receives the second frame");
    assert_eq!(
        decode_frame(&first_wire_two)
            .expect("second frame decodes")
            .sequence,
        2
    );
}

#[tokio::test]
async fn zero_capacity_is_raised_and_publishing_without_receivers_succeeds() {
    let bus = LocalBus::new(0);
    assert_eq!(
        bus.publish("qat/lost", b"before-subscribe")
            .expect("publish"),
        1
    );
    assert_eq!(bus.next_sequence(), 2);

    let mut receiver = bus.subscribe();
    assert_eq!(
        bus.publish("qat/seen", b"after-subscribe")
            .expect("publish"),
        2
    );
    let wire = timeout(RECV_TIMEOUT, receiver.recv())
        .await
        .expect("receiver receives in time")
        .expect("receiver receives");
    let frame = decode_frame(&wire).expect("frame decodes");
    assert_eq!(frame.sequence, 2);
    assert_eq!(frame.payload, b"after-subscribe");
}

#[tokio::test]
async fn slow_subscribers_observe_lag_and_then_the_newest_frame() {
    let bus = LocalBus::new(1);
    let mut receiver = bus.subscribe();
    for index in 0..3u64 {
        let sequence = bus
            .publish("qat/lag", &index.to_be_bytes())
            .expect("publish");
        assert_eq!(sequence, index + 1);
    }

    match receiver.recv().await {
        Err(RecvError::Lagged(skipped)) => assert!(skipped >= 1, "lagged count was {skipped}"),
        other => panic!("expected a lagged broadcast receiver, got {other:?}"),
    }
    let newest = receiver.recv().await.expect("newest frame is readable");
    let frame = decode_frame(&newest).expect("newest frame decodes");
    assert_eq!(frame.sequence, 3);
    assert_eq!(frame.payload, 2u64.to_be_bytes());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_publishers_get_unique_monotonic_sequences() {
    let bus = LocalBus::new(256);
    let mut receiver = bus.subscribe();
    let mut tasks = Vec::new();
    for index in 0..64u64 {
        let bus = bus.clone();
        tasks.push(tokio::spawn(async move {
            bus.publish("qat/concurrent", &index.to_be_bytes())
                .expect("publish")
        }));
    }

    let mut issued = BTreeSet::new();
    for task in tasks {
        let sequence = timeout(RECV_TIMEOUT, task)
            .await
            .expect("publisher finishes in time")
            .expect("publisher task succeeds");
        assert!(
            issued.insert(sequence),
            "sequence {sequence} was issued twice"
        );
    }
    assert_eq!(issued.len(), 64);
    assert_eq!(bus.next_sequence(), 65);

    let mut received = BTreeSet::new();
    let mut payloads = BTreeSet::new();
    for _ in 0..64 {
        let wire = timeout(RECV_TIMEOUT, receiver.recv())
            .await
            .expect("frame arrives in time")
            .expect("frame arrives");
        let frame = decode_frame(&wire).expect("frame decodes");
        let payload_index =
            u64::from_be_bytes(frame.payload.as_slice().try_into().expect("8-byte payload"));
        assert!(payload_index < 64);
        payloads.insert(payload_index);
        received.insert(frame.sequence);
    }
    assert_eq!(received, issued);
    assert_eq!(payloads.len(), 64);
}
