// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Djinn's grants, carried by the binary (custody D14). The principal named
//! [`NAME`] takes these; an installed file never states them. Custody
//! isolation plan, H2 inventory.

use serde_json::{Value, json};

/// The principal that takes the built-in grants.
pub const NAME: &str = "djinn";

/// Djinn's grants. Every release or act waits for the owner once per unlock
/// (`consent`); a guest delegation waits per signature (`sign_consent`).
/// Tests pass `"none"` for both.
#[must_use]
pub fn djinn_grants(consent: &str, sign_consent: &str) -> Value {
    json!(
    [
      {"operation": "status"}, {"operation": "lock"}, {"operation": "unlock"}, {"operation": "snapshot"},
      {"operation": "release", "profile": "current", "consent": consent, "salts": [
        {"named": "djinn-door"},
        {"exact": "isocosm/table/v1"}, {"exact": "isocosm/table/records/v1"},
        {"exact": "mesh-author"}, {"exact": "distillery-personal-mesh"},
        {"exact": "mere.djinn/inference/data/v1"},
        {"prefix": "mere.djinn/personal-inference/writer/v1/"},
        {"prefix": "graphshell.personal-graph.writer.v1/"},
        {"prefix": "graphshell.personal-graph.group-session/v1/"},
        {"prefix": "stickleback/group-prekey-identity/v1"},
        {"exact": "woodshed.practice-session.seal.v1"},
        {"exact": "mere/knot-publish/reader/v1"},
        {"prefix": "graphshell/endpoint-session/"},
        {"prefix": "hocket/handoff/v2/"},
        {"prefix": "turnstone.place."},
        {"prefix": "turnstone/projection-endpoint/"},
        {"prefix": "personae/gemini-client-identity/v1/"},
        {"prefix": "mere.commons.writer.v1/"},
        {"prefix": "mere.commons.chat.writer.v1/"},
        {"prefix": "mere.gemot.membership.v1/"},
        {"prefix": "mere.gemot.objects.v1/"},
        {"prefix": "stickleback/group-key-writer/v1/"},
        {"delegation": "moot"},
        {"delegation": "mere.knot"}
      ]},
      {"operation": "release", "profile": "any", "consent": consent, "salts": [
        {"exact": "mesh-author"}, {"exact": "distillery-personal-mesh"},
        {"exact": "woodshed.practice-session.seal.v1"},
        {"exact": "mere/knot-publish/reader/v1"},
        {"prefix": "graphshell/endpoint-session/"},
        {"prefix": "hocket/handoff/v2/"},
        {"prefix": "turnstone.place."},
        {"prefix": "turnstone/projection-endpoint/"},
        {"prefix": "personae/gemini-client-identity/v1/"},
        {"prefix": "mere.commons.writer.v1/"},
        {"prefix": "mere.commons.chat.writer.v1/"},
        {"prefix": "mere.gemot.membership.v1/"},
        {"prefix": "mere.gemot.objects.v1/"},
        {"prefix": "stickleback/group-key-writer/v1/"},
        {"prefix": "stickleback/group-prekey-identity/v1"},
        {"delegation": "moot"},
        {"delegation": "mere.knot"}
      ]},
      {"operation": "release", "profile": "current", "source": "wallet", "consent": consent, "salts": [
        {"named": "reticulum"}, {"named": "tucket-station"}, {"named": "sennet-station"}
      ]},
      {"operation": "attest", "profile": "any", "consent": consent, "salts": [
        {"delegation": "mere.denizen"}, {"delegation": "mere.graphshell"}
      ]},
      // The old mesh author is attested, never released, to name a mesh
      // store's retired checkpoint authority (persona document D102).
      {"operation": "attest", "profile": "current", "consent": consent,
       "salts": [{"prefix": "mere/domain-writer/v1/"}, {"exact": "mesh-author"}]},
      {"operation": "sign", "profile": "current", "consent": consent,
       "purpose": {"purpose": "derived", "salts": [
         {"prefix": "mere/domain-writer/v1/"}, {"exact": "mere.graphshell/carriage-lease-key/v1"}]}},
      {"operation": "sign", "profile": "any", "consent": consent,
       "purpose": {"purpose": "derived", "salts": [{"delegation": "mere.denizen"}]}},
      {"operation": "sign", "profile": "current", "consent": sign_consent,
       "purpose": {"purpose": "delegation", "audience": "mere.graphshell"}},
      {"operation": "sign", "profile": "current", "consent": consent,
       "purpose": {"purpose": "device", "labels": ["any"]}},
      {"operation": "manage", "consent": consent},
      {"operation": "wallet", "consent": consent},
      {"operation": "payload", "consent": consent},
      {"operation": "ssh-certificate", "profile": "current", "consent": consent}
    ]
    )
}
