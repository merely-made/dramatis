// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

use std::io::Cursor;

use super::*;
use crate::frame::{read_frame, read_message, write_message};

#[test]
fn frames_round_trip_on_the_door_wire_and_refuse_oversize() {
    let message = ClientMessage::Hello {
        version: VERSION,
        nonce: "n".into(),
    };
    let mut bytes = Vec::new();
    write_message(&mut bytes, &message).unwrap();
    let body = serde_json::to_vec(&message).unwrap();
    assert_eq!(&bytes[..4], &(body.len() as u32).to_ne_bytes());
    let back: ClientMessage = read_message(&mut Cursor::new(bytes)).unwrap().unwrap();
    assert_eq!(back, message);

    let oversized = (limits::MAX_FRAME_BYTES + 1).to_ne_bytes().to_vec();
    assert!(matches!(
        read_frame(&mut Cursor::new(oversized)),
        Err(frame::FrameError::TooLarge(_))
    ));
    assert!(read_frame(&mut Cursor::new(Vec::new())).unwrap().is_none());
    assert!(read_frame(&mut Cursor::new(vec![1, 0])).is_err());
}

#[test]
fn decoders_refuse_unknown_fields_and_any_client_approval() {
    let forged = br#"{"type":"request","id":1,"instance":"i","generation":1,"operation":{"op":"sign","profile":"p","purpose":{"purpose":"root"},"salt":"","message":"","approved":true}}"#;
    assert!(frame::decode::<ClientMessage>(forged).is_err());
    let approve = br#"{"type":"request","id":1,"instance":"i","generation":1,"operation":{"op":"approve","ticket":"t"}}"#;
    assert!(frame::decode::<ClientMessage>(approve).is_err());
    let principal = br#"{"type":"hello","version":1,"nonce":"n","principal":"djinn"}"#;
    assert!(frame::decode::<ClientMessage>(principal).is_err());
}

#[test]
fn roster_device_id_has_strict_request_and_answer_shapes() {
    use serde_json::{from_value, json, to_value};

    let operation = Operation::RosterDeviceId {};
    let request = json!({"op": "roster-device-id"});
    assert_eq!(to_value(&operation).unwrap(), request);
    assert_eq!(from_value::<Operation>(request).unwrap(), operation);
    assert!(from_value::<Operation>(json!({"op": "roster-device-id", "extra": true})).is_err());

    for device_id in [None, Some("eb866723-7746-436f-aec0-a20aa0b3ce8f".to_string())] {
        let response = json!({"answer": "roster-device-id", "device_id": device_id});
        let answer = Answer::RosterDeviceId { device_id };
        assert_eq!(to_value(&answer).unwrap(), response);
        assert_eq!(from_value::<Answer>(response).unwrap(), answer);
    }
    assert!(from_value::<Answer>(json!({
        "answer": "roster-device-id", "device_id": null, "extra": true
    })).is_err());
}

#[test]
fn secrets_round_trip_redacted() {
    let secret = Secret::copy_from(b"correct horse");
    assert_eq!(format!("{secret:?}"), "Secret([redacted; 13])");
    let operation = Operation::Unlock {
        passphrase: secret.clone(),
    };
    let json = serde_json::to_vec(&operation).unwrap();
    let back: Operation = serde_json::from_slice(&json).unwrap();
    assert_eq!(back, operation);
}

#[test]
fn the_server_expectation_admits_only_the_installed_identity() {
    let expect = ServerExpectation {
        unix_uids: vec![0, 990],
        windows_sids: vec!["S-1-5-80-1".into()],
        signed: vec![SignedIdentity { team: "T".into(), identifier: "c".into(), certificate_sha1: None }],
    };
    assert!(expect.admits(&Peer::Unix { uid: 990, gid: 990, pid: None }));
    assert!(!expect.admits(&Peer::Unix { uid: 1000, gid: 1000, pid: None }));
    assert!(expect.admits(&Peer::Windows { sid: "S-1-5-80-1".into(), pid: 4, image: None }));
    assert!(!expect.admits(&Peer::Windows { sid: "S-1-5-21-9".into(), pid: 4, image: None }));
    assert!(!expect.admits(&Peer::Signed { team: "T".into(), identifier: "i".into(), certificate_sha1: None }));
    assert!(expect.admits(&Peer::Signed { team: "T".into(), identifier: "c".into(), certificate_sha1: None }));
}

#[test]
fn a_server_certificate_pin_refuses_a_sibling_signing_key() {
    let expect = ServerExpectation {
        signed: vec![SignedIdentity { team: "T".into(), identifier: "c".into(), certificate_sha1: Some("ab".repeat(20)) }],
        ..ServerExpectation::default()
    };
    let peer = |pin| Peer::Signed { team: "T".into(), identifier: "c".into(), certificate_sha1: pin };
    assert!(expect.admits(&peer(Some("AB".repeat(20)))));
    assert!(!expect.admits(&peer(Some("CD".repeat(20)))));
    assert!(!expect.admits(&peer(None)));
}

#[cfg(unix)]
mod unix {
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    use super::*;
    use crate::transport::Connection;

    fn connection(stream: UnixStream) -> Connection {
        let peer = peer::unix_peer(stream.as_raw_fd()).unwrap();
        Connection {
            stream: Box::new(stream),
            peer,
            process: Default::default(),
        }
    }

    /// The negative control: this ad-hoc-signed test binary satisfies no
    /// team requirement, so it stays a plain uid peer. The positive control
    /// needs a team-signed custodian and runs in the macOS receiving gate.
    #[cfg(target_os = "macos")]
    #[test]
    fn an_unsigned_peer_never_passes_as_a_signed_identity() {
        let (a, _b) = UnixStream::pair().unwrap();
        let candidates = [SignedIdentity { team: "ABCDE12345".into(), identifier: "com.merely.djinn.custodian".into(), certificate_sha1: None }];
        assert!(peer::signed_peer(a.as_raw_fd(), &candidates).is_none());
        let injected = [SignedIdentity { team: "X\" or anchor apple".into(), identifier: "y".into(), certificate_sha1: None }];
        assert!(peer::signed_peer(a.as_raw_fd(), &injected).is_none(), "requirement text cannot be injected");
    }

    #[test]
    fn the_os_reports_the_peer_not_the_message() {
        let (a, _b) = UnixStream::pair().unwrap();
        match peer::unix_peer(a.as_raw_fd()).unwrap() {
            Peer::Unix { uid, pid, .. } => {
                assert_eq!(uid, peer::effective_uid());
                if let Some(pid) = pid {
                    assert_eq!(pid as u32, std::process::id());
                }
            },
            other => panic!("unexpected peer {other:?}"),
        }
    }

    #[test]
    fn a_client_sends_nothing_to_an_unexpected_server() {
        let (client, mut server) = UnixStream::pair().unwrap();
        let expect = ServerExpectation {
            unix_uids: vec![peer::effective_uid().wrapping_add(1)],
            ..ServerExpectation::default()
        };
        let refused = Client::over(connection(client), &expect);
        assert!(matches!(refused, Err(ClientError::WrongServer(_))));
        // The client shut its end down without writing: end of stream.
        let mut byte = [0u8; 1];
        assert_eq!(std::io::Read::read(&mut server, &mut byte).unwrap_or(0), 0);
    }

    #[test]
    fn profile_change_fact_updates_the_generation_before_next_call() {
        let (client, mut server) = UnixStream::pair().unwrap();
        let fake = std::thread::spawn(move || {
            let ClientMessage::Hello { nonce, .. } = read_message(&mut server).unwrap().unwrap() else { panic!("hello") };
            write_message(&mut server, &ServerMessage::Opened(Session {
                version: VERSION, instance: "instance".into(), generation: 3, locked: false,
                principal: "djinn".into(), peer: Peer::Unix { uid: 1, gid: 1, pid: None },
                scopes: vec![],
                limits: Limits { max_frame_bytes: limits::MAX_FRAME_BYTES, max_queued_operations: 16, noninteractive_ms: 30_000, consent_ms: 120_000 }, nonce,
            })).unwrap();
            write_message(&mut server, &ServerMessage::Fact(Fact {
                instance: "instance".into(), generation: 4, cause: FactCause::ProfileChanged,
                locked: false, report: None, revoked: None,
            })).unwrap();
            let ClientMessage::Request { id, generation, .. } = read_message(&mut server).unwrap().unwrap() else { panic!("request") };
            assert_eq!(generation, 4);
            write_message(&mut server, &ServerMessage::Outcome {
                request: id, generation: 4, outcome: Outcome::Success { answer: Answer::Done {} },
            }).unwrap();
        });
        let expect = ServerExpectation { unix_uids: vec![peer::effective_uid()], ..ServerExpectation::default() };
        let client = Client::over(connection(client), &expect).unwrap();
        assert_eq!(client.wait_for_change(3, Duration::from_secs(5)).generation, 4);
        assert!(matches!(client.call(Operation::Status {}, Duration::from_secs(5)), Outcome::Success { .. }));
        fake.join().unwrap();
        let observed = client.wait_for_change(4, Duration::from_secs(5));
        assert!(!observed.alive);
        assert_eq!(client.call(Operation::Status {}, Duration::from_secs(1)), Outcome::unknown("custodian-lost"));
    }

    #[test]
    fn a_lost_connection_is_an_unknown_outcome_never_success() {
        let (client, mut server) = UnixStream::pair().unwrap();
        let fake = std::thread::spawn(move || {
            let hello: ClientMessage = read_message(&mut server).unwrap().unwrap();
            let ClientMessage::Hello { nonce, .. } = hello else {
                panic!("expected hello")
            };
            let session = Session {
                version: VERSION,
                instance: "instance".into(),
                generation: 3,
                locked: false,
                principal: "djinn".into(),
                peer: Peer::Unix { uid: 1, gid: 1, pid: None },
                scopes: vec![],
                limits: Limits {
                    max_frame_bytes: limits::MAX_FRAME_BYTES,
                    max_queued_operations: 16,
                    noninteractive_ms: 30_000,
                    consent_ms: 120_000,
                },
                nonce,
            };
            write_message(&mut server, &ServerMessage::Opened(session)).unwrap();
            let request: ClientMessage = read_message(&mut server).unwrap().unwrap();
            let ClientMessage::Request { instance, generation, .. } = request else {
                panic!("expected request")
            };
            assert_eq!((instance.as_str(), generation), ("instance", 3));
            write_message(
                &mut server,
                &ServerMessage::Fact(Fact {
                    instance: "instance".into(),
                    generation: 4,
                    cause: FactCause::Lock,
                    locked: true,
                    report: None,
                    revoked: None,
                }),
            )
            .unwrap();
            // Drop the connection with the request unanswered.
        });
        let expect = ServerExpectation {
            unix_uids: vec![peer::effective_uid()],
            ..ServerExpectation::default()
        };
        let client = Client::over(connection(client), &expect).unwrap();
        assert_eq!(client.session().generation, 3);
        let outcome = client.call(Operation::Lock {}, Duration::from_secs(5));
        assert_eq!(outcome, Outcome::unknown("custodian-lost"));
        fake.join().unwrap();
        let observed = client.wait_for_change(3, Duration::from_secs(1));
        assert_eq!(observed.generation, 4, "the lock fact was folded before the loss");
        assert!(observed.locked);
        assert!(!client.observed().alive);
        assert_eq!(client.call(Operation::Status {}, Duration::from_secs(1)), Outcome::unknown("custodian-lost"));
    }
}

#[cfg(windows)]
#[test]
fn a_client_admits_its_server_to_identify_it_and_can_do_so_again() {
    let user = crate::peer::current_user_sid().unwrap();
    for _ in 0..2 {
        crate::transport::admit_identification(&["S-1-5-18".to_string(), user.clone()]).unwrap();
    }
    assert!(crate::transport::admit_identification(&["not a SID".to_string()]).is_err());
    assert!(crate::transport::admit_identification(&[]).is_ok());
}

/// A pipe stream reads on one handle while another thread writes on its
/// clone, as the client's reader thread and its calls do.
#[cfg(windows)]
#[test]
fn a_pipe_writes_while_its_clone_is_blocked_in_a_read() {
    use crate::transport::{Connector, Listener, NamedPipeConnector, NamedPipeListener};
    use std::io::{Read, Write};
    use std::time::Duration;
    let user = crate::peer::current_user_sid().unwrap();
    let name = format!(r"\\.\pipe\custody-wire-duplex-{}", std::process::id());
    let listener = NamedPipeListener::new(&name, &user);
    let server = std::thread::spawn(move || {
        let mut connection = listener.accept().unwrap();
        let mut byte = [0u8; 1];
        connection.stream.read_exact(&mut byte).unwrap();
        connection.stream.write_all(&byte).unwrap();
        byte[0]
    });
    std::thread::sleep(Duration::from_millis(200));
    let connection = NamedPipeConnector::new(&name).connect().unwrap();
    let mut reader = connection.stream.try_clone_duplex().unwrap();
    let read = std::thread::spawn(move || {
        let mut byte = [0u8; 1];
        reader.read_exact(&mut byte).map(|_| byte[0])
    });
    std::thread::sleep(Duration::from_millis(200));
    let (done, wrote) = std::sync::mpsc::channel();
    let mut writer = connection.stream;
    std::thread::spawn(move || {
        let _ = done.send(writer.write_all(&[7]).map(|_| writer));
    });
    let writer = wrote.recv_timeout(Duration::from_secs(3)).expect("a write must not wait behind the pending read").unwrap();
    assert_eq!(server.join().unwrap(), 7);
    assert_eq!(read.join().unwrap().unwrap(), 7);
    drop(writer);
}
