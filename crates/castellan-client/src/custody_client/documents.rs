// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! A persona's signed documents through djinn (persona document plan, phase
//! Pub): read them, and set this device's entries.

use uuid::Uuid;

use super::{BlockingCustodyClient, CustodyClient, CustodyClientError, mismatch};
use crate::custody::{CustodyAnswer, CustodyCall, DeviceEntry, PersonaDocuments, TakenDocument};

fn expect_documents(answer: CustodyAnswer) -> Result<PersonaDocuments, CustodyClientError> {
    match answer {
        CustodyAnswer::Documents(documents) => Ok(documents),
        other => Err(mismatch("documents", &other)),
    }
}

fn expect_taken(answer: CustodyAnswer) -> Result<TakenDocument, CustodyClientError> {
    match answer {
        CustodyAnswer::DocumentTaken(taken) => Ok(taken),
        other => Err(mismatch("take_persona_document", &other)),
    }
}

fn publish(persona: Uuid, device_label: Option<String>, entries: Vec<DeviceEntry>) -> CustodyCall {
    CustodyCall::PublishDeviceEntries {
        persona,
        device_label,
        entries,
    }
}

impl CustodyClient {
    /// The signed documents of wallet `persona`; absent, the persona in use.
    ///
    /// # Errors
    ///
    /// The application's or the custodian's refusal, or a transport error.
    pub async fn documents(
        &mut self,
        persona: Option<Uuid>,
    ) -> Result<PersonaDocuments, CustodyClientError> {
        expect_documents(self.call(CustodyCall::Documents { persona }).await?)
    }

    /// Set this machine's entries in its device document for `persona`
    /// under labels the application may use; answers the documents as they
    /// then stand.
    ///
    /// # Errors
    ///
    /// The application's or the custodian's refusal, or a transport error.
    pub async fn publish_device_entries(
        &mut self,
        persona: Uuid,
        device_label: Option<String>,
        entries: Vec<DeviceEntry>,
    ) -> Result<PersonaDocuments, CustodyClientError> {
        expect_documents(self.call(publish(persona, device_label, entries)).await?)
    }

    /// Hand custody a signed persona document for a persona whose document
    /// it holds. Custody verifies it and keeps the later of the two.
    ///
    /// # Errors
    ///
    /// The application's or the custodian's refusal (a document that does
    /// not verify, or a persona custody holds no document for), or a
    /// transport error.
    pub async fn take_persona_document(
        &mut self,
        document: String,
    ) -> Result<TakenDocument, CustodyClientError> {
        expect_taken(self.call(CustodyCall::TakePersonaDocument { document }).await?)
    }
}

impl BlockingCustodyClient {
    /// See [`CustodyClient::documents`].
    ///
    /// # Errors
    ///
    /// As [`CustodyClient::documents`].
    pub fn documents(
        &mut self,
        persona: Option<Uuid>,
    ) -> Result<PersonaDocuments, CustodyClientError> {
        expect_documents(self.call(CustodyCall::Documents { persona })?)
    }

    /// See [`CustodyClient::publish_device_entries`].
    ///
    /// # Errors
    ///
    /// As [`CustodyClient::publish_device_entries`].
    pub fn publish_device_entries(
        &mut self,
        persona: Uuid,
        device_label: Option<String>,
        entries: Vec<DeviceEntry>,
    ) -> Result<PersonaDocuments, CustodyClientError> {
        expect_documents(self.call(publish(persona, device_label, entries))?)
    }

    /// See [`CustodyClient::take_persona_document`].
    ///
    /// # Errors
    ///
    /// As [`CustodyClient::take_persona_document`].
    pub fn take_persona_document(
        &mut self,
        document: String,
    ) -> Result<TakenDocument, CustodyClientError> {
        expect_taken(self.call(CustodyCall::TakePersonaDocument { document })?)
    }
}
