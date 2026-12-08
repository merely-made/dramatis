// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! A persona's signed documents through the custodian (persona document
//! plan, phase Pub). The custodian derives every key and signs; only the
//! signed text comes back.

use castellan_client::custody::{DeviceEntry, PersonaDocuments, TakenDocument};

use super::*;

fn documents(answer: Answer) -> Result<PersonaDocuments, CustodyRefusal> {
    let Answer::Documents {
        persona,
        devices,
        tag,
    } = answer
    else {
        return Err(unexpected());
    };
    Ok(PersonaDocuments {
        persona,
        devices,
        tag,
    })
}

impl RemoteHost {
    pub(super) fn wallet_documents(
        &self,
        persona: Option<PersonaId>,
    ) -> Result<PersonaDocuments, CustodyRefusal> {
        let persona = persona.map(|persona| persona.as_uuid().to_string());
        documents(self.call(Operation::Documents { persona }, NONINTERACTIVE)?)
    }

    pub(super) fn wallet_publish_entries(
        &self,
        persona: PersonaId,
        device_label: Option<&str>,
        entries: &[DeviceEntry],
    ) -> Result<PersonaDocuments, CustodyRefusal> {
        let operation = Operation::PublishDeviceEntries {
            persona: persona.as_uuid().to_string(),
            device_label: device_label.map(str::to_string),
            entries: crate::custody_host::wire_entries(entries),
        };
        documents(self.call(operation, PROMPTED)?)
    }

    pub(super) fn wallet_take_document(
        &self,
        document: &str,
    ) -> Result<TakenDocument, CustodyRefusal> {
        let document = document.into();
        let operation = Operation::TakePersonaDocument { document };
        let Answer::DocumentTaken { stored, listed } = self.call(operation, NONINTERACTIVE)?
        else {
            return Err(unexpected());
        };
        Ok(TakenDocument { stored, listed })
    }
}
