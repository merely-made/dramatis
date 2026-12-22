use serde_json::{Value, json};

pub const NAME: &str = "djinn";

#[must_use]
pub fn djinn_grants(consent: &str, sign_consent: &str) -> Value {
    json!(
    [
      {"operation": "status"}, {"operation": "lock"}, {"operation": "unlock"}, {"operation": "snapshot"},
      {"operation": "release", "profile": "current", "consent": consent, "salts": [
        {"exact": "mere.djinn/inference/data/v1"},
        {"prefix": "graphshell.personal-graph.group-session/v1/"},
        {"exact": "woodshed.practice-session.seal.v1"},
        {"prefix": "turnstone.place.secrets.v1/"},
        {"prefix": "personae/gemini-client-identity/v1/"}
      ]},
      {"operation": "release", "profile": "any", "consent": consent, "salts": [
        {"exact": "woodshed.practice-session.seal.v1"},
        {"prefix": "turnstone.place.secrets.v1/"},
        {"prefix": "personae/gemini-client-identity/v1/"}
      ]},
      {"operation": "release", "profile": "current", "source": "wallet", "consent": consent, "salts": [
        {"named": "reticulum"}, {"named": "tucket-station"}, {"named": "sennet-station"}
      ]},
      {"operation": "sign", "profile": "current", "consent": consent,
       "purpose": {"purpose": "derived", "source": "wallet", "salts": [
         {"prefix": "mere/signalman/sited-station-control/v1/"},
         {"prefix": "mere/signalman/station-readings/v1/"}]}},
      {"operation": "sign", "profile": "current", "consent": consent,
       "purpose": {"purpose": "derived", "salts": [{"named": "djinn-door"}]}},
      {"operation": "sign", "profile": "current", "consent": consent,
       "purpose": {"purpose": "derived", "salts": [
         {"exact": "isocosm/table/records/v1"},
         {"prefix": "mere.djinn/personal-inference/writer/v1/"},
         {"prefix": "graphshell.personal-graph.writer.v1/"},
         {"exact": "mere.graphshell/webrtc-host-signing/v1"}
       ]}},
      {"operation": "sign", "profile": "any", "consent": consent,
       "purpose": {"purpose": "derived", "salts": [
         {"prefix": "hocket/handoff/v3/"},
         {"prefix": "turnstone.place.founding.v1/"},
         {"prefix": "turnstone.place.delegation.v1/"},
         {"prefix": "turnstone.place.protected-catalogue-id.v1/"},
         {"prefix": "turnstone/projection-endpoint/"},
         {"exact": "turnstone.clip-edition.v1"},
         {"prefix": "gemot/catalogue-advertisement/v1/"},
         {"prefix": "mere.gemot.standing.writer.v1/"},
         {"prefix": "mere.commons.writer.v1/"},
         {"prefix": "mere.commons.chat.writer.v1/"},
         {"prefix": "mere.gemot.membership.v1/"},
         {"prefix": "mere.gemot.objects.v1/"},
         {"prefix": "stickleback/group-key-writer/v1/"},
         {"prefix": "stickleback/group-prekey-identity/v1"},
         {"delegation": "moot"},
         {"delegation": "mere.knot"}
       ]}},
      {"operation": "attest", "profile": "any", "consent": consent, "salts": [
        {"delegation": "mere.denizen"}, {"delegation": "mere.graphshell"}
      ]},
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
      {"operation": "unassociated", "consent": consent},
      {"operation": "ssh-certificate", "profile": "current", "consent": consent}
    ]
    )
}
