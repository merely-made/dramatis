use serde::{Deserialize, Serialize};

pub use peer_facts::{Peer, SignedIdentity};
#[cfg(unix)]
pub use peer_facts::{effective_uid, unix_peer};
#[cfg(target_os = "macos")]
pub use peer_facts::signed_peer;
#[cfg(windows)]
pub use peer_facts::{current_user_sid, pipe_client_peer, process_image, service_sid};
#[cfg(windows)]
pub use crate::transport::windows::{PipeSecurity, owner_pipe_sddl};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerExpectation {
    #[serde(default)]
    pub unix_uids: Vec<u32>,
    #[serde(default)]
    pub windows_sids: Vec<String>,
    #[serde(default)]
    pub signed: Vec<SignedIdentity>,
}

impl ServerExpectation {
    pub fn admits(&self, peer: &Peer) -> bool {
        match peer {
            Peer::Unix { uid, .. } => self.unix_uids.contains(uid),
            Peer::Windows { sid, .. } => self.windows_sids.iter().any(|s| s == sid),
            Peer::Signed { team, identifier, certificate_sha1 } => self
                .signed
                .iter()
                .any(|s| &s.team == team && &s.identifier == identifier
                    && s.certificate_sha1.as_ref().is_none_or(|expected|
                        certificate_sha1.as_ref().is_some_and(|actual| expected.eq_ignore_ascii_case(actual)))),
        }
    }
}
