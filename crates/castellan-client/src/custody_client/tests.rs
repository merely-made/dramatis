// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

use personae::{IdentityProvider, InMemoryProvider};

use super::*;
use crate::custody::ReleasedSecret;

#[cfg(unix)]
#[test]
fn bounded_custody_status_times_out_a_stalled_handshake() {
    use std::os::unix::{fs::PermissionsExt, net::UnixListener};
    use std::time::{Duration, Instant};
    let path = std::path::PathBuf::from(format!(
        "/tmp/alembic-status-{}.sock",
        uuid::Uuid::new_v4().simple()
    ));
    let listener = UnixListener::bind(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let (stop, stopped) = std::sync::mpsc::channel();
    let server = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && stopped.try_recv().is_err() {
            match listener.accept() {
                Ok((_stream, _)) => {
                    let _ = stopped.recv_timeout(Duration::from_secs(3));
                    break;
                },
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                },
                Err(_) => break,
            }
        }
    });
    let start = Instant::now();
    let result = BlockingCustodyClient::status_at_timeout(
        path.to_str().unwrap(),
        AppId::new("turnstone"),
        None,
        Duration::from_millis(150),
    );
    let elapsed = start.elapsed();
    let _ = stop.send(());
    server.join().unwrap();
    std::fs::remove_file(path).unwrap();
    assert!(
        matches!(result, Err(CustodyClientError::Transport(AppClientError::Io(ref error)))
        if error.kind() == std::io::ErrorKind::TimedOut)
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "status must not wait for the stalled resident"
    );
}

fn secrets_of(provider: &InMemoryProvider, salts: &[&[u8]]) -> CustodyAnswer {
    CustodyAnswer::Secrets {
        master: provider.master_public_key().to_bytes(),
        secrets: salts
            .iter()
            .map(|salt| ReleasedSecret {
                salt: salt.to_vec(),
                secret: *provider.derive_secret(salt).unwrap(),
            })
            .collect(),
    }
}

#[test]
fn a_release_answers_each_salt_with_its_bytes_alone() {
    let provider = InMemoryProvider::from_seed([0x41; 32]);
    let mut released = expect_secrets(secrets_of(&provider, &[b"seal", b"other"])).unwrap();
    assert_eq!(released.master, provider.master_public_key());
    assert_eq!(*released.take(b"seal").unwrap(), *provider.derive_secret(b"seal").unwrap());
    assert!(released.take(b"seal").is_none(), "taken once");
    assert!(!format!("{released:?}").contains(&format!("{:?}", *provider.derive_secret(b"other").unwrap())));
}

#[test]
fn absent_and_locked_are_pending_and_nothing_else_is() {
    let absent = CustodyClientError::Absent(AppClientError::Closed);
    assert!(absent.is_pending());
    assert!(CustodyClientError::Refused(CustodyRefusal::Locked).is_pending());
    assert!(!CustodyClientError::Refused(CustodyRefusal::NotReleasable).is_pending());
}
