// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! A one-time read of a persona's whole catalog, secrets included, for the
//! custody D14 credential export. Not an exercise: it ignores quarantine
//! (the export carries every item), never changes a record, and returns the
//! secrets in clearing buffers. The caller holds vault authority.

use chatelaine::{Collection, CredentialId, Item};
use zeroize::Zeroizing;

use crate::items::records::StoredPayload;
use crate::items::{ItemStore, ItemStoreError, Payload};

/// One credential's sealed secret, copied out.
pub enum ExportedSecret {
    /// An OTP seed, and the next HOTP counter when counter-based.
    Otp {
        /// The seed bytes.
        secret: Zeroizing<Vec<u8>>,
        /// The next HOTP counter.
        counter: Option<u64>,
    },
    /// Sealed bytes: the credential's CXF JSON, or a Secret Service secret.
    Bytes(Zeroizing<Vec<u8>>),
}

/// An item and the secrets of its credentials that hold one.
pub struct ExportedItem {
    /// The item's metadata.
    pub item: Item,
    /// Each sealed secret by credential id (a link holds none).
    pub secrets: Vec<(CredentialId, ExportedSecret)>,
}

/// A persona's items and collections.
pub struct ExportedCatalog {
    /// Every indexed item, quarantined ones included.
    pub items: Vec<ExportedItem>,
    /// The collections, nested as stored.
    pub collections: Vec<Collection>,
}

impl ItemStore {
    /// Read every item with its secrets, for a one-time export.
    pub fn export_all(&self) -> Result<ExportedCatalog, ItemStoreError> {
        let transaction = self.begin();
        let index = transaction.index()?;
        let mut items = Vec::new();
        for id in &index.items {
            let item = transaction.indexed(*id)?;
            let mut secrets = Vec::new();
            for credential in &item.credentials {
                let record: Option<StoredPayload> = self.storage.load_record(self.payload_path(credential.id))?;
                let Some(record) = record else { continue };
                self.check_payload(item.id, credential.id, &record)?;
                let secret = match &record.payload {
                    Payload::Otp { secret, counter } => ExportedSecret::Otp {
                        secret: Zeroizing::new(secret.clone()),
                        counter: *counter,
                    },
                    Payload::Secret { bytes } => ExportedSecret::Bytes(Zeroizing::new(bytes.clone())),
                };
                secrets.push((credential.id, secret));
            }
            items.push(ExportedItem { item, secrets });
        }
        Ok(ExportedCatalog { items, collections: index.collections })
    }
}
