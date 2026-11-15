// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Linux desktop sessions: padlock KEKs as Secret Service items (padlock
//! profile §3.6, custody D9). For a desktop session only: a custodian running
//! as a system service under its own UID has no session bus to reach.
//!
//! One item per slot in the default collection, found by its attributes; its
//! secret is the slot's random 32-byte KEK, never the root. A locked
//! collection is unlocked through the desktop's own prompt; a refusal, a
//! missing item or no daemon is an `Err`, never a new key.

use std::collections::HashMap;
use std::sync::Arc;

use personae::IdentityError;
use secret_service::EncryptionType;
use secret_service::blocking::SecretService;
use zeroize::Zeroizing;

use super::auto_unlock_provider::{AutoUnlockRootProvider, install_auto_unlock_provider};

const APPLICATION: &str = "mere.padlock";

fn error(what: &str, e: impl std::fmt::Display) -> IdentityError {
    IdentityError::Backend(format!("secret service: {what}: {e}"))
}

fn attributes(account: &str) -> HashMap<&str, &str> {
    HashMap::from([("application", APPLICATION), ("slot", account)])
}

/// The Secret Service as a padlock KEK store.
pub struct SecretServiceKek;

impl AutoUnlockRootProvider for SecretServiceKek {
    fn backend(&self) -> &'static str {
        "secret-service"
    }

    fn slot_method(&self) -> &'static str {
        "secsvc"
    }

    fn create(&self, account: &str, key: &[u8; 32]) -> Result<(), IdentityError> {
        let service = SecretService::connect(EncryptionType::Dh).map_err(|e| error("connect", e))?;
        let collection = service.get_default_collection().map_err(|e| error("default collection", e))?;
        collection.ensure_unlocked().map_err(|e| error("unlock", e))?;
        let existing = collection.search_items(attributes(account)).map_err(|e| error("search", e))?;
        if !existing.is_empty() {
            return Err(error("create", "the item already exists"));
        }
        collection
            .create_item("Mere wallet padlock key", attributes(account), key, false, "application/octet-stream")
            .map(drop)
            .map_err(|e| error("create", e))
    }

    fn load(&self, account: &str) -> Result<Option<Zeroizing<[u8; 32]>>, IdentityError> {
        let service = SecretService::connect(EncryptionType::Dh).map_err(|e| error("connect", e))?;
        let collection = service.get_default_collection().map_err(|e| error("default collection", e))?;
        let items = collection.search_items(attributes(account)).map_err(|e| error("search", e))?;
        let Some(item) = items.first() else {
            return Ok(None);
        };
        item.ensure_unlocked().map_err(|e| error("unlock", e))?;
        let secret = Zeroizing::new(item.get_secret().map_err(|e| error("read", e))?);
        let mut key = Zeroizing::new([0u8; 32]);
        if secret.len() != 32 {
            return Err(error("read", "the item is not a 32-byte key"));
        }
        key.copy_from_slice(&secret);
        Ok(Some(key))
    }

    fn discard(&self, account: &str) {
        let Ok(service) = SecretService::connect(EncryptionType::Dh) else {
            return;
        };
        let Ok(collection) = service.get_default_collection() else {
            return;
        };
        if let Ok(items) = collection.search_items(attributes(account)) {
            for item in items {
                let _ = item.delete();
            }
        }
    }
}

/// Install the Secret Service as this process's OS-KEK store. For a host in a
/// desktop session; the system-service custodian never calls it.
pub fn install_secret_service_kek() {
    install_auto_unlock_provider(Arc::new(SecretServiceKek));
}
