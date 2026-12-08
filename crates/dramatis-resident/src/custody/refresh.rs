// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! The refresh after a rotation, for an application (persona document D47
//! to D49). The declaration and grant admitted the call; custody makes and
//! opens the message, and the application carries the bytes.

use super::*;

/// Answer one refresh call.
pub(super) async fn answer(
    keeper: &Keeper,
    app: &AppId,
    call: CustodyCall,
) -> Result<CustodyAnswer, CustodyRefusal> {
    unlocked(keeper)?;
    let name = call.operation().name();
    let host = Arc::clone(keeper.host());
    let answer = tokio::task::spawn_blocking(move || match call {
        CustodyCall::MakeRefresh { device_id } => host
            .make_refresh(device_id)
            .map(|message| CustodyAnswer::Refresh { message }),
        CustodyCall::InstallRefresh { message } => host
            .install_refresh(&message)
            .map(CustodyAnswer::Refreshed),
        _ => Err(CustodyRefusal::NotReleasable),
    })
    .await
    .map_err(failed)??;
    tracing::info!(app = %app, step = name, "answered a refresh call");
    Ok(answer)
}
