// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! The wallet's secret half, moved from pandect (dramatis repo plan, DR-B,
//! ruling D8): the identity seed and the unlock ladder that opens it, this
//! host's delegated-device identity, the remote-auth wrapping keys, the
//! private-epoch bridge, first-launch bootstrap, and the grant flows that sign
//! or wrap with them (issue, refresh, revoke, enrollment install). pandect
//! keeps the public manifests, the roster, the grant vocabulary and the file
//! layout these write into.

mod at_rest;
mod bootstrap;
mod carry;
mod devices;
mod enroll;
mod epochs;
mod issue;
mod masters;
mod padlock_file;
mod refresh;
mod refresh_message;
mod revoke;
mod root;
mod sealer;
mod secrets;
mod wrapping;

#[cfg(test)]
mod carry_tests;
#[cfg(test)]
mod refresh_message_tests;
#[cfg(test)]
mod revocation_tests;
#[cfg(test)]
mod store_test_support;
#[cfg(test)]
mod test_support;
#[cfg(test)]
mod trust_tests;
#[cfg(test)]
mod validate_tests;

// What the moved flows name from pandect, as they named it from inside it.
use sporran::wallet_grant::*;
use sporran::wallet_store::*;
use personae::carry::{DeviceId, RemoteAuthRevocationOutcome};

pub use at_rest::{
    WalletSecretRefusal, is_sealed_wallet_record, migrate_legacy_wallet_secrets,
    raw_legacy_wallet_secrets, sealed_secret_matches_raw,
};
pub use root::{
    WALLET_PADLOCK_FILENAME, WalletUnlock, add_wallet_os_slot, add_wallet_passphrase_slot,
    change_wallet_passphrase, create_wallet_padlock_with_passphrase, migrate_wallet_root_to_padlock,
    remove_wallet_padlock_slot, seal_legacy_wallet_secrets, unlock_wallet_with_passphrase,
    wallet_padlock_path, wallet_padlock_slots, with_wallet_unlocked,
};
pub use bootstrap::{
    WalletBootstrapMode, bootstrap_wallet_state, ensure_profile_record, ensure_wallet_state,
};
pub use devices::{
    ensure_local_device_identity, load_local_device_identity, load_local_device_identity_read_only,
    load_remote_auth_wrapping_key_bridge,
    revoked_document_tags, save_local_device_identity, save_remote_auth_wrapping_key_bridge,
};
pub use refresh_message::{
    OpenedRefresh, check_remote_auth_refresh, install_remote_auth_refresh,
    make_remote_auth_refresh,
};
pub use enroll::{
    install_remote_auth_enrollment_bundle, install_remote_auth_enrollment_bundle_with_wrapping_key,
    install_remote_auth_pairing_bundle, remote_auth_pairing_bundle,
};
pub use epochs::{
    ensure_persona_epoch_bridge, load_current_private_epoch, load_persona_epoch_bridge,
    save_persona_epoch_bridge, stage_persona_private_epoch,
};
pub use issue::{issue_remote_auth_device_grant, issue_remote_auth_device_grant_for_pairing};
pub use carry::{CarryStatus, carry_or_fresh, carry_staging_dir};
pub use masters::{NoPersonaMasters, PersonaMasters, no_master};
pub use revoke::revoke_remote_auth_device;
pub use sealer::{epoch_sealer_for_persona, unseal_persona_payload};
pub use secrets::{
    identity_seed_locked_at_startup, load_identity_seed, load_identity_seed_read_only,
    relock_wallet_after_manual_unlock, save_identity_seed, unlock_wallet_with_auto_os,
    wallet_local_secrets_locked,
};

pub(crate) use refresh::{
    refresh_remote_auth_private_read_grants, upsert_persona_capability_slots,
};
pub(crate) use wrapping::{
    keep_wrapping_key, load_kept_wrapping_key, load_remote_auth_wrapping_key,
    remove_remote_auth_wrapping_key, upsert_remote_auth_wrapping_key,
};
