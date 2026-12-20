use qat_mesh::{
    archived_frame, decode_frame, encode_frame, ArchivedMeshFrame, MeshError, MeshFrame,
    FRAME_LENGTH_PREFIX_BYTES, MAX_FRAME_BYTES,
};
use serde::{Deserialize, Serialize};

fn sample_frame() -> MeshFrame {
    MeshFrame {
        topic: "qat/telemetry/agents/zero-copy".to_owned(),
        sequence: 0x0102_0304_0506_0708,
        timestamp_us: 1_766_000_000_123_456,
        payload: (0..=255u8).cycle().take(4096).collect(),
    }
}

#[test]
fn wire_layout_and_roundtrip_are_stable() {
    let frame = sample_frame();
    let wire = encode_frame(&frame).expect("frame encodes");

    assert!(wire.len() > FRAME_LENGTH_PREFIX_BYTES);
    let declared = u32::from_be_bytes([wire[0], wire[1], wire[2], wire[3]]) as usize;
    assert_eq!(declared, wire.len() - FRAME_LENGTH_PREFIX_BYTES);

    let decoded = decode_frame(&wire).expect("frame decodes");
    assert_eq!(decoded, frame);

    let archived = archived_frame(&wire).expect("archived frame validates");
    assert_eq!(
        archived.to_frame().expect("archived frame materializes"),
        frame
    );
    // The generated archived fields are public and usable directly.
    assert_eq!(archived.topic.as_str(), frame.topic);
    assert_eq!(archived.sequence, frame.sequence);
    assert_eq!(archived.timestamp_us, frame.timestamp_us);
    assert_eq!(archived.payload.as_slice(), frame.payload.as_slice());
}

#[test]
fn archived_accessors_are_true_zero_copy() {
    let frame = sample_frame();
    let wire = encode_frame(&frame).expect("frame encodes");
    let wire_start = wire.as_ptr() as usize;
    let wire_end = wire_start + wire.len();

    let archived = archived_frame(&wire).expect("archived frame validates");
    assert_eq!(archived.topic(), frame.topic);
    assert_eq!(archived.sequence(), frame.sequence);
    assert_eq!(archived.timestamp_us(), frame.timestamp_us);
    assert_eq!(archived.payload(), frame.payload.as_slice());

    // Every borrowed slice points inside the encoded buffer, never at the
    // original MeshFrame's heap allocations.
    let topic_start = archived.topic().as_ptr() as usize;
    let payload_start = archived.payload().as_ptr() as usize;
    assert!(
        topic_start >= wire_start && topic_start < wire_end,
        "archived topic does not point into the encoded buffer"
    );
    assert!(
        payload_start >= wire_start && payload_start < wire_end,
        "archived payload does not point into the encoded buffer"
    );
    assert_ne!(payload_start, frame.payload.as_ptr() as usize);

    // The unaligned rkyv format must allow access from arbitrary offsets.
    // Shift the complete wire frame by one byte inside a fresh allocation.
    assert_eq!(std::mem::align_of::<ArchivedMeshFrame>(), 1);
    let mut shifted = vec![0u8; wire.len() + 1];
    shifted[1..].copy_from_slice(&wire);
    let shifted_archived = archived_frame(&shifted[1..]).expect("shifted archived frame validates");
    assert_eq!(shifted_archived.topic(), frame.topic);
    assert_eq!(shifted_archived.payload(), frame.payload.as_slice());
    assert_eq!(
        shifted_archived
            .to_frame()
            .expect("shifted frame materializes"),
        frame
    );
}

#[test]
fn empty_payload_and_long_topic_still_roundtrip() {
    let frame = MeshFrame {
        topic: format!("qat/{}", "long-topic-segment/".repeat(32)),
        sequence: 0,
        timestamp_us: -42,
        payload: Vec::new(),
    };
    let wire = encode_frame(&frame).expect("frame encodes");
    assert_eq!(decode_frame(&wire).expect("frame decodes"), frame);
    let archived = archived_frame(&wire).expect("archived frame validates");
    assert_eq!(archived.topic(), frame.topic);
    assert!(archived.payload().is_empty());
    assert_eq!(archived.timestamp_us(), -42);
}

#[test]
fn malformed_frames_are_rejected_without_panicking() {
    for short in [&b""[..], &b"\x00"[..], &b"\x00\x00\x00"[..]] {
        assert!(matches!(
            decode_frame(short),
            Err(MeshError::InvalidFrame(_))
        ));
        assert!(matches!(
            archived_frame(short),
            Err(MeshError::InvalidFrame(_))
        ));
    }

    // Prefix longer and shorter than the actual body.
    let too_long = [0u8, 0, 0, 5, 1, 2, 3, 4];
    let too_short = [0u8, 0, 0, 3, 1, 2, 3, 4];
    for wire in [&too_long[..], &too_short[..]] {
        assert!(matches!(
            decode_frame(wire),
            Err(MeshError::InvalidFrame(_))
        ));
        assert!(matches!(
            archived_frame(wire),
            Err(MeshError::InvalidFrame(_))
        ));
    }

    // A correct prefix with a body that is not a valid archive.
    let junk = [
        0u8, 0, 0, 16, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff,
    ];
    assert!(decode_frame(&junk).is_err());
    assert!(archived_frame(&junk).is_err());

    // Corruption inside an otherwise well-formed frame must fail validation.
    let frame = sample_frame();
    let mut wire = encode_frame(&frame).expect("frame encodes");
    for byte in &mut wire[FRAME_LENGTH_PREFIX_BYTES + 8..] {
        *byte ^= 0xa5;
    }
    assert!(decode_frame(&wire).is_err());
    assert!(archived_frame(&wire).is_err());

    // A length prefix above the configured limit is refused before allocation.
    let oversized_prefix = (MAX_FRAME_BYTES as u32 + 1).to_be_bytes();
    assert!(matches!(
        decode_frame(&oversized_prefix),
        Err(MeshError::FrameTooLarge { .. })
    ));
    assert!(matches!(
        archived_frame(&oversized_prefix),
        Err(MeshError::FrameTooLarge { .. })
    ));
}

#[test]
fn oversized_payload_is_refused_by_the_encoder() {
    let frame = MeshFrame {
        topic: "qat/oversized".to_owned(),
        sequence: 1,
        timestamp_us: 2,
        payload: vec![0u8; MAX_FRAME_BYTES + 1],
    };
    match encode_frame(&frame) {
        Err(MeshError::FrameTooLarge { length, max }) => {
            assert_eq!(length, MAX_FRAME_BYTES + 1);
            assert_eq!(max, MAX_FRAME_BYTES);
        }
        other => panic!("oversized frame was not refused: {other:?}"),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Telemetry {
    node: String,
    score: u32,
    tags: Vec<String>,
}

#[test]
fn json_helpers_and_serde_roundtrip() {
    let telemetry = Telemetry {
        node: "node-alpha".to_owned(),
        score: 99,
        tags: vec!["observed".to_owned(), "evidence".to_owned()],
    };
    let frame = MeshFrame::json("qat/telemetry", &telemetry).expect("JSON frame builds");
    assert_eq!(frame.topic, "qat/telemetry");
    assert_eq!(frame.sequence, 0);
    assert!(frame.timestamp_us > 1_600_000_000_000_000);

    let decoded: Telemetry = frame.json_payload().expect("JSON payload decodes");
    assert_eq!(decoded, telemetry);
    assert!(matches!(
        frame.json_payload::<u64>(),
        Err(MeshError::Json(_))
    ));

    let json = serde_json::to_string(&frame).expect("frame serializes");
    let parsed: MeshFrame = serde_json::from_str(&json).expect("frame deserializes");
    assert_eq!(parsed, frame);

    let wire = encode_frame(&frame).expect("JSON frame encodes");
    assert_eq!(decode_frame(&wire).expect("JSON frame decodes"), frame);
}
