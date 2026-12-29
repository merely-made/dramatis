use super::*;
use crate::frame::read_frame;

fn request(id: u64, len: usize) -> ClientMessage {
    ClientMessage::Request {
        id,
        generation: 21,
        instance: "fixture".into(),
        operation: Operation::EpochKeys {
            persona: "first".into(),
            device_label: Some("local".into()),
            keys: vec![EpochKeyRequest {
                context: VAULT.into(),
                device_bound: false,
                public_only: false,
                generation: None,
                unmarked: Some(KeyMatch::Item {
                    kind: UnmarkedKind::KnotSync,
                    binding: b"binding".as_slice().into(),
                    sealed: vec![18; len].into(),
                }),
            }],
        },
    }
}

#[test]
fn only_large_items_use_bounded_pieces_and_the_next_frame_stays_intact() {
    let mut wire = Vec::new();
    let large = request(4, 2 * PIECE + 77);
    let small = request(5, 100);
    assert!(matches!(
        write_message(&mut wire, &large),
        Err(FrameError::TooLarge(_))
    ));
    assert!(wire.is_empty());
    send(&mut wire, &large).unwrap();
    send(&mut wire, &small).unwrap();
    let mut reader = wire.as_slice();
    let header = read_frame(&mut reader).unwrap().unwrap();
    assert!(decode::<ClientMessage>(&header).is_err());
    let transfer = Start::parse(&header).unwrap();
    assert_eq!(transfer.receive(&mut reader).unwrap(), large);
    assert_eq!(read_message(&mut reader).unwrap(), Some(small));
    assert!(reader.is_empty());
}

#[test]
fn partial_interleaved_reordered_or_corrupted_items_never_become_requests() {
    let mut wire = Vec::new();
    send(&mut wire, &request(9, PIECE + 16)).unwrap();
    let mut reader = wire.as_slice();
    let header = read_frame(&mut reader).unwrap().unwrap();
    let mut value: serde_json::Value = serde_json::from_slice(&header).unwrap();
    value["type"] = "unmarked-piece-v1".into();
    assert!(Start::parse(&serde_json::to_vec(&value).unwrap()).is_err());
    value.as_object_mut().unwrap().remove("type");
    assert!(Start::parse(&serde_json::to_vec(&value).unwrap()).is_err());
    let receive = |mut input: &[u8]| Start::parse(&header).unwrap().receive(&mut input);
    assert!(receive(&reader[..reader.len() - 1]).is_err());
    let mut pieces = Vec::new();
    while let Some(part) = read_message::<_, Piece>(&mut reader).unwrap() {
        pieces.push(part);
    }
    let encode = |pieces: &[Piece]| {
        let mut out = Vec::new();
        for part in pieces {
            write_message(&mut out, part).unwrap();
        }
        out
    };
    assert_eq!(pieces.len(), 3);
    pieces.swap(0, 1);
    assert!(receive(&encode(&pieces)).is_err());
    pieces.swap(0, 1);
    pieces[2].id += 1;
    assert!(receive(&encode(&pieces)).is_err());
    pieces[2].id -= 1;
    pieces[2].data = Secret::copy_from(&[17; 16]);
    assert!(receive(&encode(&pieces)).is_err());
    let mut header = Start::parse(&header).unwrap();
    header.sealed_len = u32::MAX;
    assert!(Start::parse(&serde_json::to_vec(&header).unwrap()).is_err());
    assert!(bounded(0, 0).is_err());
    assert!(bounded(1, MAX_ITEM_BYTES).is_err());
    assert!(bounded(0, MAX_ITEM_BYTES / 4 * 3).is_ok());
}
