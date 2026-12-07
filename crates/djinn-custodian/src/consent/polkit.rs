// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! polkit's `CheckAuthorization` over the system bus, through `zbus_polkit`.
//! The subject is the requester: its process handle from `SO_PEERPIDFD`
//! (never a pid) and its uid, so pid reuse cannot move it. polkit 124 or
//! later takes that subject; an older one, a peer without a handle, a lost
//! bus or any error refuses.
//!
//! The bus socket is connected with std before confinement
//! ([`Polkit::connect`]); the connection itself is built after it, so zbus
//! and the threads it starts only ever run confined. A lost bus is not
//! reconnected: consent refuses until the custodian restarts.

use std::collections::HashMap;
use std::os::unix::net::UnixStream;
use std::sync::Mutex;

use zbus::connection::Builder;
use zbus_polkit::policykit1::{AuthorityProxy, CheckAuthorizationFlags, Subject};

use super::{Mechanism, POLKIT_ACTION};
use crate::core::Prompt;

/// The system bus at its standard path; no environment is consulted.
pub const SYSTEM_BUS: &str = "/run/dbus/system_bus_socket";

/// What the mechanism holds between uses.
enum Bus {
    /// Connected before confinement, not yet handed to zbus.
    Socket(UnixStream),
    Up(zbus::Connection),
    Lost,
}

pub struct Polkit {
    action: String,
    bus: Mutex<Bus>,
}

impl Polkit {
    /// Connect the system bus socket. Call before confinement.
    ///
    /// # Errors
    /// The system bus is not there.
    pub fn connect() -> Result<Self, String> {
        let socket = UnixStream::connect(SYSTEM_BUS).map_err(|e| format!("connect {SYSTEM_BUS}: {e}"))?;
        Ok(Self { action: POLKIT_ACTION.into(), bus: Mutex::new(Bus::Socket(socket)) })
    }

    async fn connection(&self) -> zbus::Result<zbus::Connection> {
        let socket = {
            let mut bus = self.bus.lock().unwrap_or_else(|e| e.into_inner());
            match std::mem::replace(&mut *bus, Bus::Lost) {
                Bus::Up(connection) => {
                    *bus = Bus::Up(connection.clone());
                    return Ok(connection);
                },
                Bus::Socket(socket) => socket,
                Bus::Lost => return Err(zbus::Error::Failure("the system bus is gone".into())),
            }
        };
        // No call is cut short before the consent limit; it is that limit.
        let connection = Builder::unix_stream(socket).method_timeout(custody_wire::limits::CONSENT).build().await?;
        *self.bus.lock().unwrap_or_else(|e| e.into_inner()) = Bus::Up(connection.clone());
        Ok(connection)
    }

    /// polkit's answer, or why it was not asked.
    async fn check(&self, pidfd: std::os::fd::BorrowedFd<'_>, uid: u32) -> zbus::Result<Answer> {
        let proxy = AuthorityProxy::new(&self.connection().await?).await?;
        let owned = pidfd.try_clone_to_owned().map_err(zbus::Error::from)?;
        let subject = Subject::new_for_owner(owned, uid.cast_signed());
        let id = uuid::Uuid::new_v4().to_string();
        let answer = proxy
            .check_authorization(&subject, &self.action, &HashMap::new(), CheckAuthorizationFlags::ALLOW_USER_INTERACTION, &id)
            .await;
        match answer {
            Ok(result) => Ok(Answer { authorized: result.is_authorized, challenge: result.is_challenge }),
            Err(error) => {
                // The deadline surfaces here as a timed-out call; withdraw the dialog.
                let _ = proxy.cancel_check_authorization(&id).await;
                Err(error)
            },
        }
    }
}

struct Answer {
    authorized: bool,
    challenge: bool,
}

/// Every refusal says why on stderr, so a lost bus, a missing handle and an
/// owner's no do not look alike in the log.
fn refused(why: &str) -> bool {
    eprintln!("djinn-custodian: polkit consent refused: {why}");
    false
}

impl Mechanism for Polkit {
    fn present(&self, prompt: &Prompt) -> bool {
        let custody_wire::Peer::Unix { uid, .. } = &prompt.requester else {
            return refused("the requester is not a local Unix peer");
        };
        let Some(pidfd) = prompt.process.fd() else {
            return refused("the requester has no process handle (SO_PEERPIDFD)");
        };
        match zbus::block_on(self.check(pidfd, *uid)) {
            Ok(Answer { authorized: true, challenge: false }) => true,
            // A challenge with no agent to ask is a refusal, as is a dismissal.
            Ok(Answer { challenge: true, .. }) => refused("polkit asked for a challenge no agent answered"),
            Ok(Answer { .. }) => refused("polkit answered not authorized"),
            Err(error) => refused(&format!("polkit was not asked or did not answer: {error}")),
        }
    }
}
