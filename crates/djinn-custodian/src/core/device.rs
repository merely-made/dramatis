// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Device-key admission and handling (persona document D6): a signing grant
//! whose device rules name the label admits the carrier key, the
//! key-agreement key, the author public key and author signatures alike, and publishing a device's
//! entries under labels it names every one of (D34).

use super::*;
use crate::host::Documents;

/// The documents answer on the wire.
pub(super) fn documents_answer(held: Documents) -> Answer {
    Answer::Documents {
        persona: held.persona,
        devices: held.devices,
        tag: held.tag,
    }
}

/// One label, and how a petition's summary names it.
fn one(label: &Bytes) -> (Vec<&[u8]>, String) {
    let digest = blake3::hash(&label.0).to_hex();
    (vec![label.0.as_slice()], format!("device:{digest}"))
}

impl Core {
    /// The grant that admits a device operation, its consent and summary.
    pub(super) fn authorize_device(
        &self,
        principal: &Principal,
        operation: &Operation,
    ) -> Result<(usize, Consent, Summary), Refusal> {
        let digest = |bytes: &[u8]| blake3::hash(bytes).to_hex().to_string();
        let entries_json;
        let (name, persona, (labels, scope_text), signed): (&'static str, &String, _, &[u8]) =
            match operation {
                Operation::DeviceCarrierKey { persona, label, .. } => {
                    ("device-carrier-key", persona, one(label), &[])
                },
                Operation::DeviceAgreementKey { persona, label, .. } => {
                    ("device-agreement-key", persona, one(label), &[])
                },
                Operation::DeviceAuthorKey { persona, label, .. } => {
                    ("device-author-key", persona, one(label), &[])
                },
                Operation::DeviceAuthorSign {
                    persona,
                    label,
                    message,
                    ..
                } => ("device-author-sign", persona, one(label), &message.0),
                Operation::PublishDeviceEntries {
                    persona, entries, ..
                } if !entries.is_empty() => {
                    let labels: Vec<&[u8]> =
                        entries.iter().map(|entry| entry.label.as_bytes()).collect();
                    let mut hasher = blake3::Hasher::new();
                    for label in &labels {
                        hasher.update(&(label.len() as u64).to_le_bytes());
                        hasher.update(label);
                    }
                    let text = format!("device:{}", hasher.finalize().to_hex());
                    entries_json =
                        serde_json::to_vec(entries).map_err(|_| Refusal("operation-or-scope"))?;
                    (
                        "publish-device-entries",
                        persona,
                        (labels, text),
                        &entries_json,
                    )
                },
                _ => return Err(Refusal("operation-or-scope")),
            };
        if signed.len() > MAX_SIGNED_BYTES {
            return Err(Refusal("message-too-large"));
        }
        // The grant names the labels; the open profile must be in its scope.
        let current = self.vault.profile().unwrap_or_default();
        let (index, consent) = principal
            .grants
            .iter()
            .enumerate()
            .find_map(|(index, grant)| match grant {
                Grant::Sign {
                    profile: scope,
                    purpose: PurposeRule::Device { labels: rules },
                    consent,
                } if scope.covers(current, current)
                    && labels
                        .iter()
                        .all(|label| rules.iter().any(|rule| rule.allows(label))) =>
                {
                    Some((index, *consent))
                },
                _ => None,
            })
            .ok_or(Refusal("operation-or-scope"))?;
        // A public key is public: no petition, as for `PublicKey`.
        let consent = match operation {
            Operation::DeviceAuthorKey { .. } => Consent::None,
            _ => consent,
        };
        Ok((
            index,
            consent,
            (name, persona.clone(), scope_text, digest(signed)),
        ))
    }

    /// Run one admitted device-key operation.
    pub(super) fn perform_device(&mut self, operation: Operation) -> Outcome {
        let answer = match operation {
            Operation::DeviceCarrierKey {
                persona,
                device_label,
                label,
            } => self
                .vault
                .device_carrier_key(&persona, device_label.as_deref(), &label.0)
                .map(|key| {
                    let seed = zeroize::Zeroizing::new(key.to_seed());
                    Answer::Seed {
                        public_key: key.public_key().to_bytes(),
                        seed: Secret::copy_from(&*seed),
                    }
                }),
            Operation::DeviceAgreementKey {
                persona,
                device_label,
                label,
            } => self
                .vault
                .device_agreement_key(&persona, device_label.as_deref(), &label.0)
                .map(|key| Answer::Seed {
                    public_key: key.public_key(),
                    seed: Secret::copy_from(&*key.secret()),
                }),
            Operation::DeviceAuthorKey {
                persona,
                device_label,
                label,
            } => self
                .vault
                .device_author_key(&persona, device_label.as_deref(), &label.0)
                .map(|key| Answer::PublicKey { key }),
            Operation::DeviceAuthorSign {
                persona,
                device_label,
                label,
                message,
            } => self
                .vault
                .device_author_sign(&persona, device_label.as_deref(), &label.0, &message.0)
                .map(|signed| Answer::Signature {
                    public_key: signed.public_key,
                    signature: signed.signature,
                    attestation: signed.attestation,
                }),
            Operation::PublishDeviceEntries {
                persona,
                device_label,
                entries,
            } => self
                .vault
                .publish_device_entries(&persona, device_label.as_deref(), &entries)
                .map(documents_answer),
            _ => Err(Refusal("operation-or-scope")),
        };
        answer.map_or_else(
            |refusal| Outcome::refused(refusal.0),
            |answer| Outcome::Success { answer },
        )
    }
}
