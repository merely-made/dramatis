use insigne::delegation::{
    CapabilityScope, DelegationCertificate, DelegationParent, SignedDelegationCertificate,
};
use serde::{Deserialize, Serialize};

use crate::Bytes;

/// Evidence for the main key's grant to a listed computer, never a friend's own file.
/// Custody verifies it against the list it holds itself.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadingProof {
    pub device: String,
    pub permit: Bytes,
    pub previous: Option<SignedDelegationCertificate>,
}

impl ReadingProof {
    /// Bind the device document key without exposing it or its other labels to friends.
    /// Renewal must concern this very machine even if another lists the same service keys.
    pub fn certificate(
        root: [u8; 32],
        device: [u8; 32],
        signer: [u8; 32],
        endpoint: [u8; 32],
        start: u64,
        end: u64,
    ) -> DelegationCertificate {
        let resource =
            blake3::hash(&[b"mere/friend-reads/v1".as_slice(), &root, &endpoint].concat());
        let scope = CapabilityScope {
            domain: "mere.graphshell".into(),
            resource: resource.as_bytes().to_vec(),
            path_prefix: "/gemini".into(),
            actions: ["fetch".into()].into(),
        };
        let mut binding = blake3::Hasher::new_derive_key("dramatis/friend-reading/machine/v1");
        binding.update(&device);
        binding.update(&root);
        binding.update(&endpoint);
        binding.update(&signer);
        binding.update(&start.to_le_bytes());
        binding.update(&end.to_le_bytes());
        DelegationCertificate::new(
            DelegationParent::Root(root),
            root,
            signer,
            scope,
            start,
            start,
            Some(end),
            1,
            *binding.finalize().as_bytes(),
        )
    }
}
