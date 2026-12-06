// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! The cards: a pure function of the secret-free [`State`].
//!
//! The same words the application's window used, as labelled values and badges.
//! Each card also names what its actions mean ([`Target`]) so an intent is
//! decided by the card it was sent to and never by free text.
use crate::intents::*;
use crate::state::{Snapshot, State};
use chirograph::{
    AdvertisedAction, CardValueV1, IntentEffect, IntentReference, PortableCardV1,
};
use dramatis::view::VaultLockView;
use personae::ProfileId;

/// What a card's actions act on, indexed into the snapshot it was built from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Target {
    Status,
    Vault,
    Authentication,
    Persona(ProfileId),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ModelCard {
    pub key: String,
    pub card: PortableCardV1,
    pub actions: Vec<AdvertisedAction>,
    pub target: Target,
}

fn value(label: &str, value: impl Into<String>) -> CardValueV1 {
    CardValueV1 {
        label: label.into(),
        value: value.into(),
    }
}

fn action(
    intent: &str,
    schema: &str,
    label: &str,
    explanation: &str,
    effect: IntentEffect,
) -> AdvertisedAction {
    AdvertisedAction {
        intent: IntentReference(intent.into()),
        label: label.into(),
        explanation: explanation.into(),
        payload_schema: schema.into(),
        input_form: None,
        effect,
        icon: None,
    }
}

fn card(title: &str, values: Vec<CardValueV1>, badges: &[&str]) -> PortableCardV1 {
    PortableCardV1 {
        title: title.into(),
        values,
        badges: badges.iter().map(|b| (*b).into()).collect(),
        media: Vec::new(),
    }
}

/// Every card the surface serves for `state`, in reading order.
///
/// An action is advertised only when the vault's lock state allows it:
/// nothing that reaches a secret is offered while the vault is locked. While a
/// request is outstanding the actions stay on their cards, so the controls a
/// person was using keep their place, and the status card carries the `busy`
/// badge; a host shows them disabled and `invoke` refuses them until Djinn
/// answers.
pub(crate) fn model(state: &State) -> Vec<ModelCard> {
    let mut cards = vec![status(state)];
    let Some(snapshot) = &state.snapshot else {
        return cards;
    };
    let locked = snapshot.lock == VaultLockView::Locked;
    cards.push(vault(snapshot, locked));
    cards.push(authentication(locked));
    cards.extend(personae(snapshot, locked));
    cards
}

fn status(state: &State) -> ModelCard {
    let connection = match &state.snapshot {
        None => "Identity pending. Djinn must be running to manage your personae.",
        Some(_) => "Connected to Djinn.",
    };
    let mut values = vec![
        value("Connection", connection),
        value("Notice", state.notice.clone()),
    ];
    if state.busy {
        values.push(value("Request", "Waiting for Djinn."));
    }
    ModelCard {
        key: "dramatis:status".into(),
        // The badge `status` is the live region: it stays the first card and
        // keeps its place whatever the notice says.
        card: card(
            "Status",
            values,
            if state.busy {
                &["status", "busy"]
            } else {
                &["status"]
            },
        ),
        actions: vec![action(
            RECONNECT_INTENT,
            RECONNECT_SCHEMA,
            "Reconnect",
            "Ask Djinn for the current roster and vault state.",
            IntentEffect::Curation,
        )],
        target: Target::Status,
    }
}

fn vault(snapshot: &Snapshot, locked: bool) -> ModelCard {
    let (state, detail) = if locked {
        (
            "Locked",
            "Vault locked. Unlock with Djinn to choose a persona.",
        )
    } else {
        (
            "Unlocked",
            "Vault unlocked. Djinn holds your keys and asks for consent.",
        )
    };
    let actions = if locked {
        vec![action(
            UNLOCK_INTENT,
            UNLOCK_SCHEMA,
            "Unlock with Djinn",
            "Djinn asks for the vault passphrase in its own native prompt.",
            IntentEffect::ExternalEffect,
        )]
    } else {
        vec![action(
            LOCK_INTENT,
            LOCK_SCHEMA,
            "Lock vault",
            "Djinn locks the vault until you unlock it again.",
            IntentEffect::DomainTruth,
        )]
    };
    let mut values = vec![value("State", state), value("Detail", detail)];
    if let Some(mismatch) = &snapshot.profile_mismatch {
        let held = persona_name(snapshot, &mismatch.held);
        let wanted = persona_name(snapshot, &mismatch.wanted);
        values.push(value(
            "Profile",
            format!("Djinn holds {held}. This app was started for {wanted}. Identity is pending."),
        ));
        values.push(value(
            "Switch",
            format!("Choose {wanted} on its card to switch Djinn to it."),
        ));
    }
    if snapshot.roster.entries.is_empty() {
        values.push(value(
            "Personae",
            "No personae yet. Create one with Djinn's personae-vault tool.",
        ));
    }
    ModelCard {
        key: "dramatis:vault".into(),
        card: card("Vault", values, &["vault"]),
        actions,
        target: Target::Vault,
    }
}

/// A persona's display name from the roster, or its id when it is not listed.
fn persona_name(snapshot: &Snapshot, id: &str) -> String {
    snapshot
        .roster
        .entries
        .iter()
        .find(|entry| entry.id.0 == id)
        .map_or_else(|| id.to_string(), |entry| entry.display_name.clone())
}

fn authentication(locked: bool) -> ModelCard {
    ModelCard {
        key: "dramatis:authentication".into(),
        card: card(
            "Authentication",
            vec![value(
                "Passphrase",
                "Change the passphrase for this computer’s vault. Djinn asks for the current and new passphrases in its own native prompts.",
            )],
            &["authentication"],
        ),
        actions: if locked {
            Vec::new()
        } else {
            vec![action(
                CHANGE_PASSPHRASE_INTENT,
                CHANGE_PASSPHRASE_SCHEMA,
                "Change passphrase…",
                "Djinn opens its native prompts. This surface never sees a passphrase.",
                IntentEffect::ExternalEffect,
            )]
        },
        target: Target::Authentication,
    }
}

fn personae(snapshot: &Snapshot, locked: bool) -> Vec<ModelCard> {
    snapshot
        .roster
        .entries
        .iter()
        .map(|entry| {
            let choice = if entry.chosen {
                "In use."
            } else if locked {
                "Unlock the vault to choose a persona."
            } else {
                "Available to choose."
            };
            let mut actions = Vec::new();
            if !locked && !entry.chosen {
                actions.push(action(
                    CHOOSE_PERSONA_INTENT,
                    CHOOSE_PERSONA_SCHEMA,
                    &format!("Choose {}", entry.display_name),
                    "Make this the persona in use. Djinn remembers the choice.",
                    IntentEffect::DomainTruth,
                ));
            }
            ModelCard {
                key: format!("dramatis:persona:{}", entry.id.0),
                card: card(
                    &entry.display_name,
                    vec![
                        value("Persona", entry.id.0.clone()),
                        value("Slots", entry.slot_count.to_string()),
                        value("Choice", choice),
                    ],
                    &[if entry.chosen { "in use" } else { "persona" }],
                ),
                actions,
                target: Target::Persona(entry.id.clone()),
            }
        })
        .collect()
}
