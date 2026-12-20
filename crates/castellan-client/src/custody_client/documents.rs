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
    pub async fn documents(
        &mut self,
        persona: Option<Uuid>,
    ) -> Result<PersonaDocuments, CustodyClientError> {
        expect_documents(self.call(CustodyCall::Documents { persona }).await?)
    }

    pub async fn publish_device_entries(
        &mut self,
        persona: Uuid,
        device_label: Option<String>,
        entries: Vec<DeviceEntry>,
    ) -> Result<PersonaDocuments, CustodyClientError> {
        expect_documents(self.call(publish(persona, device_label, entries)).await?)
    }

    pub async fn take_persona_document(
        &mut self,
        document: String,
    ) -> Result<TakenDocument, CustodyClientError> {
        expect_taken(self.call(CustodyCall::TakePersonaDocument { document }).await?)
    }
}

impl BlockingCustodyClient {
    pub fn documents(
        &mut self,
        persona: Option<Uuid>,
    ) -> Result<PersonaDocuments, CustodyClientError> {
        expect_documents(self.call(CustodyCall::Documents { persona })?)
    }

    pub fn publish_device_entries(
        &mut self,
        persona: Uuid,
        device_label: Option<String>,
        entries: Vec<DeviceEntry>,
    ) -> Result<PersonaDocuments, CustodyClientError> {
        expect_documents(self.call(publish(persona, device_label, entries))?)
    }

    pub fn take_persona_document(
        &mut self,
        document: String,
    ) -> Result<TakenDocument, CustodyClientError> {
        expect_taken(self.call(CustodyCall::TakePersonaDocument { document })?)
    }
}
