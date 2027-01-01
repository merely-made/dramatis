use chirograph::{ActionFormChoiceV1, ActionFormFieldV1, ActionFormV1, IntentEffect};

use crate::cards::{ModelCard, Target, action, card, value};
use crate::intents::*;
use crate::join::Flow;

pub(crate) const MACHINE_FIELD: &str = "machine";

/// The machines card, and the join card while a join is under way or has just ended.
pub(crate) fn cards(flow: &Flow, locked: bool, persona_in_use: bool) -> Vec<ModelCard> {
    let mut cards = vec![machines(flow, locked, persona_in_use)];
    if !flow.headline().is_empty() {
        cards.push(join(flow));
    }
    cards
}

fn machines(flow: &Flow, locked: bool, persona_in_use: bool) -> ModelCard {
    let seen = flow.nearby();
    let nearby = match seen {
        [] => "None seen offering a join.".to_string(),
        seen => seen.iter().map(|m| m.name.as_str()).collect::<Vec<_>>().join(", "),
    };
    let mut actions = Vec::new();
    if !locked && !flow.busy() {
        if persona_in_use {
            actions.push(action(
                ADD_MACHINE_INTENT,
                ADD_MACHINE_SCHEMA,
                "Add a machine…",
                "Opens a join for the persona in use. Both machines show a code; confirm it on each.",
                IntentEffect::ExternalEffect,
            ));
        }
        actions.push(action(
            LOOK_NEARBY_INTENT,
            LOOK_NEARBY_SCHEMA,
            "Look for nearby machines",
            "Djinn searches the local network for a machine offering a join.",
            IntentEffect::Curation,
        ));
        if !seen.is_empty() {
            let mut join = action(
                JOIN_NEARBY_INTENT,
                JOIN_NEARBY_SCHEMA,
                "Join a nearby machine…",
                "This machine joins the persona that machine is offering.",
                IntentEffect::ExternalEffect,
            );
            join.input_form = Some(ActionFormV1::new(JOIN_NEARBY_SCHEMA).with_field(
                ActionFormFieldV1 {
                    name: MACHINE_FIELD.into(),
                    label: "Machine".into(),
                    description: "The machine that is offering the join.".into(),
                    required: true,
                    choices: seen
                        .iter()
                        .map(|m| ActionFormChoiceV1 {
                            value: m.id.clone(),
                            label: m.name.clone(),
                            description: None,
                        })
                        .collect(),
                },
            ));
            actions.push(join);
        }
        actions.push(action(
            JOIN_TICKET_INTENT,
            JOIN_TICKET_SCHEMA,
            "Join with a ticket…",
            "Djinn asks for the ticket in its own window. Copy it from the other machine.",
            IntentEffect::ExternalEffect,
        ));
    }
    ModelCard {
        key: "dramatis:machines".into(),
        card: card(
            "Machines",
            vec![
                value(
                    "Joining",
                    "Another of your machines can join the persona in use. It gets its own key, \
                     never the main one.",
                ),
                value("Nearby", nearby),
            ],
            &["machines"],
        ),
        actions,
        target: Target::Machines,
    }
}

fn join(flow: &Flow) -> ModelCard {
    let mut values = vec![value("Step", flow.headline())];
    if let Some(ticket) = flow.ticket() {
        values.push(value("Ticket", ticket));
    }
    if let Some(code) = flow.code() {
        values.push(value("Code", code));
    }
    let cancel = |label: &str, explanation: &str| {
        action(
            CANCEL_JOIN_INTENT,
            CANCEL_JOIN_SCHEMA,
            label,
            explanation,
            IntentEffect::ExternalEffect,
        )
    };
    let actions = if flow.code().is_some() {
        vec![
            action(
                CODES_MATCH_INTENT,
                CODES_MATCH_SCHEMA,
                "They match",
                "Djinn then asks you to confirm the code in its own prompt.",
                IntentEffect::ExternalEffect,
            ),
            cancel("They don't match", "Stops the join. Nothing is joined."),
        ]
    } else if flow.busy() {
        vec![cancel("Cancel", "Stops the join. Nothing is joined.")]
    } else {
        vec![cancel("Close", "Clears this card.")]
    };
    ModelCard {
        key: "dramatis:join".into(),
        card: card(
            "Joining",
            values,
            if flow.failed() { &["join", "failed"] } else { &["join"] },
        ),
        actions,
        target: Target::Join,
    }
}
