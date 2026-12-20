use personae::{DeviceAgreement, DeviceKeypair};

use super::{HostCustody, Refusal, Signed, persona_id};

impl HostCustody {
    pub fn device_carrier_key(
        &self,
        persona: &str,
        device_label: Option<&str>,
        label: &[u8],
    ) -> Result<DeviceKeypair, Refusal> {
        self.unlocked()?;
        crate::wallet::device_carrier_key(self.wallet()?, persona_id(persona)?, device_label, label)
    }

    pub fn device_agreement_key(
        &self,
        persona: &str,
        device_label: Option<&str>,
        label: &[u8],
    ) -> Result<DeviceAgreement, Refusal> {
        self.unlocked()?;
        crate::wallet::device_agreement(self.wallet()?, persona_id(persona)?, device_label, label)
    }

    pub fn device_author_key(
        &self,
        persona: &str,
        device_label: Option<&str>,
        label: &[u8],
    ) -> Result<[u8; 32], Refusal> {
        self.unlocked()?;
        let author = crate::wallet::device_author(
            self.wallet()?,
            persona_id(persona)?,
            device_label,
            label,
        )?;
        Ok(author.public_key().to_bytes())
    }

    pub fn device_author_sign(
        &self,
        persona: &str,
        device_label: Option<&str>,
        label: &[u8],
        message: &[u8],
    ) -> Result<Signed, Refusal> {
        self.unlocked()?;
        let author = crate::wallet::device_author(
            self.wallet()?,
            persona_id(persona)?,
            device_label,
            label,
        )?;
        Ok(Signed {
            public_key: author.public_key().to_bytes(),
            signature: author.sign(message).to_bytes(),
            attestation: None,
        })
    }
}
