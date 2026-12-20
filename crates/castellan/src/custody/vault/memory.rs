use super::*;

#[derive(Default, Clone)]
pub struct InMemoryStorage {
    inner: std::sync::Arc<std::sync::Mutex<HashMap<ProfileId, ProfileBytes>>>,
}

struct ProfileBytes {
    display_name: String,
    master_seed: Option<[u8; 32]>,
    persona_master: Option<[u8; 32]>,
    slots: HashMap<ProtocolKey, SerializedSlot>,
}

struct SerializedSlot {
    kind: String,
    payload: Vec<u8>,
    bootstrap_state_dir: Option<PathBuf>,
    lineage: CredentialLineage,
    unlock_tier: UnlockTier,
    is_bootstrap: bool,
}

impl InMemoryStorage {
    pub fn new() -> Self {
        Self::default()
    }
}

fn serialize_slot(slot: &IdentitySlot) -> SerializedSlot {
    match slot {
        IdentitySlot::Direct {
            kind,
            payload,
            lineage,
            unlock_tier,
        } => SerializedSlot {
            kind: kind.clone(),
            payload: payload.as_slice().to_vec(),
            bootstrap_state_dir: None,
            lineage: *lineage,
            unlock_tier: *unlock_tier,
            is_bootstrap: false,
        },
        IdentitySlot::Bootstrap {
            kind,
            bootstrap,
            state_dir,
            lineage,
            unlock_tier,
        } => SerializedSlot {
            kind: kind.clone(),
            payload: bootstrap.as_slice().to_vec(),
            bootstrap_state_dir: Some(state_dir.clone()),
            lineage: *lineage,
            unlock_tier: *unlock_tier,
            is_bootstrap: true,
        },
    }
}

fn deserialize_slot(s: &SerializedSlot) -> IdentitySlot {
    if s.is_bootstrap {
        IdentitySlot::Bootstrap {
            kind: s.kind.clone(),
            bootstrap: SecretBytes::new(s.payload.clone()),
            state_dir: s
                .bootstrap_state_dir
                .clone()
                .unwrap_or_else(|| PathBuf::from(".")),
            lineage: s.lineage,
            unlock_tier: s.unlock_tier,
        }
    } else {
        IdentitySlot::Direct {
            kind: s.kind.clone(),
            payload: SecretBytes::new(s.payload.clone()),
            lineage: s.lineage,
            unlock_tier: s.unlock_tier,
        }
    }
}

impl IdentityStorage for InMemoryStorage {
    fn load_profile(&self, id: &ProfileId) -> Result<Profile, IdentityError> {
        let guard = self.inner.lock().unwrap();
        let bytes = guard
            .get(id)
            .ok_or_else(|| IdentityError::Backend(format!("profile not found: {:?}", id)))?;
        let mut slots = SlotMap::with_capacity(bytes.slots.len());
        for (k, s) in &bytes.slots {
            slots.insert(k.clone(), deserialize_slot(s));
        }
        Ok(Profile {
            id: id.clone(),
            display_name: bytes.display_name.clone(),
            master: ProfileMaster::from_stored(bytes.master_seed, bytes.persona_master)?,
            slots,
        })
    }

    fn save_profile(&self, profile: &Profile) -> Result<(), IdentityError> {
        let mut guard = self.inner.lock().unwrap();
        let mut slot_map = HashMap::with_capacity(profile.slots.len());
        for (k, s) in &profile.slots {
            slot_map.insert(k.clone(), serialize_slot(s));
        }
        let (master_seed, persona_master) = profile.master.to_stored();
        guard.insert(
            profile.id.clone(),
            ProfileBytes {
                display_name: profile.display_name.clone(),
                master_seed,
                persona_master,
                slots: slot_map,
            },
        );
        Ok(())
    }

    fn delete_profile(&self, id: &ProfileId) -> Result<(), IdentityError> {
        self.inner.lock().unwrap().remove(id);
        Ok(())
    }

    fn list_profiles(&self) -> Result<Vec<ProfileSummary>, IdentityError> {
        let guard = self.inner.lock().unwrap();
        Ok(guard
            .iter()
            .map(|(id, bytes)| ProfileSummary {
                id: id.clone(),
                display_name: bytes.display_name.clone(),
                slot_count: bytes.slots.len(),
            })
            .collect())
    }

    fn unlock_methods(&self) -> UnlockMethods {
        UnlockMethods::default()
    }

    fn lock(&self) {}

    fn is_locked(&self) -> bool {
        false
    }

    fn unlock(&self, _method: UnlockMethod<'_>) -> Result<(), IdentityError> {
        Ok(())
    }
}
