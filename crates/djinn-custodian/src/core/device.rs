// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Device-key admission and handling (persona document D6): a signing grant
//! whose device rules name the label admits the carrier key, the author
//! public key and author signatures alike.

use super::*;

impl Core {
    /// The grant that admits a device-key operation, its consent and summary.
    pub(super) fn authorize_device(
        &self,
        principal: &Principal,
        operation: &Operation,
    ) -> Result<(usize, Consent, Summary), Refusal> {
        let digest = |bytes: &[u8]| blake3::hash(bytes).to_hex().to_string();
        let (name, persona, label, signed): (&'static str, &String, &Bytes, &[u8]) = match operation
        {
            Operation::DeviceCarrierKey { persona, label, .. } => {
                ("device-carrier-key", persona, label, &[])
            },
            Operation::DeviceAuthorKey { persona, label, .. } => {
                ("device-author-key", persona, label, &[])
            },
            Operation::DeviceAuthorSign {
                persona,
                label,
                message,
                ..
            } => ("device-author-sign", persona, label, &message.0),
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
                    purpose: PurposeRule::Device { labels },
                    consent,
                } if scope.covers(current, current)
                    && labels.iter().any(|rule| rule.allows(&label.0)) =>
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
            (
                name,
                persona.clone(),
                format!("device:{}", digest(&label.0)),
                digest(signed),
            ),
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
            _ => Err(Refusal("operation-or-scope")),
        };
        answer.map_or_else(
            |refusal| Outcome::refused(refusal.0),
            |answer| Outcome::Success { answer },
        )
    }
}
