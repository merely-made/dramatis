use super::*;

impl RemoteHost {
    pub(super) fn wallet_payload(
        &self,
        persona: PersonaId,
        request: PayloadRequest,
        scope: Vec<u8>,
    ) -> Result<PayloadResult, CustodyRefusal> {
        let expected_epoch = request.custody_epoch.clone();
        let content_hash = match serde_json::to_value(request.content_hash) {
            Ok(serde_json::Value::String(text)) => text,
            _ => return Err(unexpected()),
        };
        let (operation, sealing) = match request.operation {
            AppPayload::Seal { bytes } => (
                PayloadOperation::Seal {
                    bytes: Bytes(bytes.0),
                },
                true,
            ),
            AppPayload::Unseal { bytes, marker } => (
                PayloadOperation::Unseal {
                    bytes: Bytes(bytes.0),
                    marker: serde_json::to_value(marker).map_err(|_| unexpected())?,
                },
                false,
            ),
        };
        let operation = Operation::Payload {
            profile: request.profile.0.clone(),
            persona: persona.as_uuid().to_string(),
            master: Bytes(request.master.to_vec()),
            scope: Bytes(scope),
            content_hash,
            operation,
        };
        let answer = match expected_epoch.as_ref() {
            Some(expected) => {
                let client = self.client()?;
                let observed = client.observed();
                if !observed.alive || observed.instance != expected.instance {
                    return Err(unavailable("retained payload custodian changed"));
                }
                match client.call_at(operation, expected.generation, NONINTERACTIVE) {
                    Outcome::Success { answer } => answer,
                    Outcome::Refused { code } => return Err(refusal(&code)),
                    Outcome::Unknown { .. } | Outcome::Degraded { .. } => {
                        return Err(unavailable("retained payload outcome unresolved"));
                    },
                }
            },
            None => self.call(operation, PROMPTED)?,
        };
        if let Some(expected) = expected_epoch.as_ref() {
            if self.custody_epoch()?.as_ref() != Some(expected) {
                return Err(unavailable(
                    "retained payload custody changed after admission",
                ));
            }
        }
        let Answer::Payload { bytes, marker } = answer else {
            return Err(unexpected());
        };
        Ok(match (sealing, marker) {
            (true, Some(marker)) => PayloadResult::Sealed {
                bytes: PayloadBytes(bytes.0),
                marker: serde_json::from_value(marker).map_err(|_| unexpected())?,
            },
            (false, None) => PayloadResult::Clear {
                bytes: PayloadBytes(bytes.0),
            },
            _ => return Err(unexpected()),
        })
    }
}
