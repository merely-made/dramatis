// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Enrolling a second machine for an application (persona document D40).
//! The declaration and grant admitted the step; custody makes and reads the
//! message and asks its owner to confirm the code itself (D43). The
//! application carries the bytes between machines.

use castellan_client::custody::PairingCall;

use super::*;

/// Answer one pairing step.
pub(super) async fn answer(
    keeper: &Keeper,
    app: &AppId,
    step: PairingCall,
) -> Result<CustodyAnswer, CustodyRefusal> {
    unlocked(keeper)?;
    let name = step.operation().name();
    let host = Arc::clone(keeper.host());
    let made = tokio::task::spawn_blocking(move || host.pairing(step))
        .await
        .map_err(failed)??;
    tracing::info!(app = %app, step = name, "answered a pairing step");
    Ok(CustodyAnswer::Pairing(made))
}
