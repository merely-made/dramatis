// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

// Moved from the door envelope's tests (djinn-slimming S2): custody
// answers inside `ostiary::wire`'s envelope keep their wire shape.
use ostiary::wire::AppHostMessage;

#[test]
fn secrets_custody_answer_preserves_exact_wire_fixture() {
    use crate::custody::{CustodyAnswer, CustodyRefusal};
    type Outgoing = AppHostMessage<(), (), Result<CustodyAnswer, CustodyRefusal>>;
    let answer = Outgoing::Answer {
        id: 9,
        answer: Ok(CustodyAnswer::Secrets {
            master: [0x5a; 32],
            secrets: vec![],
        }),
    };
    let fixture = r#"{"type":"answer","id":9,"answer":{"Ok":{"answer":"secrets","master":"WlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlo","secrets":[]}}}"#;
    assert_eq!(serde_json::to_string(&answer).unwrap(), fixture);
    assert_eq!(serde_json::from_str::<Outgoing>(fixture).unwrap(), answer);
}

#[test]
fn secrets_answer_round_trips_a_nonempty_secret() {
    use crate::custody::{CustodyAnswer, CustodyRefusal, ReleasedSecret};
    type Outgoing = AppHostMessage<(), (), Result<CustodyAnswer, CustodyRefusal>>;
    let answer = Outgoing::Answer {
        id: 9,
        answer: Ok(CustodyAnswer::Secrets {
            master: [0x5a; 32],
            secrets: vec![ReleasedSecret {
                salt: b"test-release-key".to_vec(),
                secret: [0x6b; 32],
            }],
        }),
    };
    let encoded = serde_json::to_string(&answer).unwrap();
    assert!(encoded.contains("WlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlo"));
    assert!(encoded.contains("a2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2s"));
    assert_eq!(serde_json::from_str::<Outgoing>(&encoded).unwrap(), answer);
}
