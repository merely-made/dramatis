use super::*;

impl Core {
    pub(in crate::core) fn authorize(
        &self,
        principal: &Principal,
        operation: &Operation,
    ) -> Result<(usize, Consent, Summary), Refusal> {
        let current = self.vault.profile().unwrap_or_default().to_string();
        let grants = || principal.grants.iter().enumerate();
        let digest = |bytes: &[u8]| blake3::hash(bytes).to_hex().to_string();
        let salts_digest = |salts: &[Bytes]| {
            let mut hasher = blake3::Hasher::new();
            for salt in salts {
                hasher.update(&(salt.0.len() as u64).to_le_bytes());
                hasher.update(&salt.0);
            }
            hasher.finalize().to_hex().to_string()
        };
        let releasable = |source: Source, profile: &str, salt: &[u8]| {
            grants().find_map(|(index, grant)| match grant {
                Grant::Release {
                    profile: scope,
                    salts: rules,
                    consent,
                    source: from,
                } if from.matches(source)
                    && scope.covers(profile, &current)
                    && rules
                        .iter()
                        .any(|r| r.allows(salt)) =>
                {
                    Some((index, *consent))
                },
                _ => None,
            })
        };
        let signable = |source: Source, profile: &str, salt: &[u8]| {
            grants().find_map(|(index, grant)| match grant {
                Grant::Sign {
                    profile: scope,
                    purpose:
                        PurposeRule::Derived {
                            source: from,
                            salts: rules,
                        },
                    consent,
                } if from.matches(source)
                    && scope.covers(profile, &current)
                    && rules
                        .iter()
                        .any(|r| r.allows(salt)) =>
                {
                    Some((index, *consent))
                },
                _ => None,
            })
        };
        let attestable = |source: Source, profile: &str, salt: &[u8]| {
            grants()
                .find_map(|(index, grant)| match grant {
                    Grant::Attest {
                        profile: scope,
                        salts: rules,
                        consent,
                        source: from,
                    } if from.matches(source)
                        && scope.covers(profile, &current)
                        && rules
                            .iter()
                            .any(|r| r.allows(salt)) =>
                    {
                        Some((index, *consent))
                    },
                    _ => None,
                })
                .or_else(|| signable(source, profile, salt))
        };
        let secret = |source: Source, profile: &str, salt: &[u8]| {
            releasable(source, profile, salt)
                .filter(|_| attestable(source, profile, salt).is_none())
        };
        let refused = || Refusal("operation-or-scope");
        match operation {
            Operation::Sign {
                profile,
                purpose,
                salt,
                message,
            } => {
                if message.0.len() > MAX_SIGNED_BYTES {
                    return Err(Refusal("message-too-large"));
                }
                let (index, consent) = grants()
                    .find_map(|(index, grant)| match (grant, purpose) {
                        (
                            Grant::Sign {
                                profile: scope,
                                purpose: PurposeRule::Delegation { audience },
                                ..
                            },
                            Purpose::Reading { .. },
                        ) if audience == "mere.graphshell" && profile == &current
                            && scope.covers(profile, &current) => Some((index, Consent::PerOperation)),
                        (
                            Grant::Sign {
                                profile: scope,
                                purpose: PurposeRule::Delegation { audience: granted },
                                consent,
                            },
                            Purpose::Delegation { audience },
                        ) if granted == audience && scope.covers(profile, &current) => {
                            Some((index, *consent))
                        },
                        (
                            Grant::Sign {
                                profile: scope,
                                purpose: PurposeRule::Root,
                                consent,
                            },
                            Purpose::Root {},
                        ) if scope.covers(profile, &current) => Some((index, *consent)),
                        _ => None,
                    })
                    .ok_or_else(refused)?;
                let master = self.vault.master_public_key().unwrap_or_default();
                match purpose {
                    Purpose::Reading { proof } => {
                        let (ask, name) = crate::delegation::reading::check(
                            self.vault.documents(None)?, &master, proof, &salt.0, &message.0,
                        )?;
                        return Ok((index, ask, ("sign", profile.clone(), name, digest(&message.0))));
                    },
                    Purpose::Delegation { audience } => {
                        crate::delegation::check(audience, &master, &salt.0, &message.0)?
                    },
                    Purpose::Root {} if salt.0.is_empty() => {},
                    Purpose::Root {} => return Err(Refusal("root-signature-takes-no-salt")),
                }
                let namespace = match purpose {
                    Purpose::Delegation { audience } => format!("delegation:{audience}"),
                    Purpose::Root {} => "root".into(),
                    Purpose::Reading { .. } => unreachable!("checked above"),
                };
                Ok((
                    index,
                    consent,
                    ("sign", profile.clone(), namespace, digest(&message.0)),
                ))
            },
            Operation::Release { profile, salts }
            | Operation::Derive {
                source: Source::Persona,
                profile: Some(profile),
                salts,
            } => self
                .release_grant(Source::Persona, profile, salts, &secret)
                .map(|(i, c)| {
                    (
                        i,
                        c,
                        (
                            "release",
                            profile.clone(),
                            "derived-keys".into(),
                            salts_digest(salts),
                        ),
                    )
                }),
            Operation::Derive {
                source,
                profile,
                salts,
            } => {
                let profile = profile.clone().unwrap_or_else(|| current.clone());
                let name = match source {
                    Source::Persona => "derived-keys",
                    Source::Wallet => "wallet-keys",
                };
                self.release_grant(*source, &profile, salts, &secret)
                    .map(|(i, c)| {
                        (
                            i,
                            c,
                            ("release", profile.clone(), name.into(), salts_digest(salts)),
                        )
                    })
            },
            Operation::Attest {
                source,
                profile,
                salt,
            } => {
                let profile = profile.clone().unwrap_or_else(|| current.clone());
                if releasable(*source, &profile, &salt.0).is_some() {
                    return Err(refused());
                }
                let (index, consent) = attestable(*source, &profile, &salt.0).ok_or_else(refused)?;
                Ok((
                    index,
                    consent,
                    ("attest", profile, "derived-key".into(), digest(&salt.0)),
                ))
            },
            Operation::SignDerived {
                source,
                profile,
                salt,
                message,
            } => {
                if message.0.len() > MAX_SIGNED_BYTES {
                    return Err(Refusal("message-too-large"));
                }
                let profile = profile.clone().unwrap_or_else(|| current.clone());
                if releasable(*source, &profile, &salt.0).is_some() {
                    return Err(refused());
                }
                let (index, consent) = signable(*source, &profile, &salt.0).ok_or_else(refused)?;
                Ok((
                    index,
                    consent,
                    (
                        "sign-derived",
                        profile,
                        "derived-key".into(),
                        digest(&message.0),
                    ),
                ))
            },
            Operation::DeviceCarrierKey { .. }
            | Operation::DeviceAgreementKey { .. }
            | Operation::DeviceAuthorKey { .. }
            | Operation::DeviceAuthorSign { .. }
            | Operation::SharedDataPermit { .. }
            | Operation::PublishDeviceEntries { .. } => self.authorize_device(principal, operation),
            Operation::Pairing { step } => self.authorize_pairing(principal, step),
            Operation::Unassociated { action } => {
                let (name, owner, key, bytes): (&'static str, &String, String, &[u8]) = match action {
                    UnassociatedAction::Create { owner } => ("unassociated-create", owner, String::new(), &[]),
                    UnassociatedAction::Sign { owner, public_key, message } => {
                        if message.0.len() > MAX_SIGNED_BYTES {
                            return Err(Refusal("message-too-large"));
                        }
                        ("unassociated-sign", owner, digest(&public_key.0), &message.0)
                    },
                };
                self.coarse(
                    principal,
                    |g| matches!(g, Grant::Unassociated { .. }),
                    (name, String::new(), format!("{} {key}", owner.chars().take(80).collect::<String>()).trim_end().to_string(), digest(bytes)),
                )
            },
            Operation::MintSshCertificate { profile, public_key, principals, valid_for_secs } => {
                let profile = profile.clone().unwrap_or_else(|| current.clone());
                let (index, consent) = grants()
                    .find_map(|(index, grant)| match grant {
                        Grant::SshCertificate { profile: scope, consent } if scope.covers(&profile, &current) => {
                            Some((index, *consent))
                        },
                        _ => None,
                    })
                    .ok_or_else(refused)?;
                let namespace = format!("{}s for {}", valid_for_secs, principals.join(","));
                Ok((
                    index,
                    consent,
                    ("ssh-certificate", profile, namespace.chars().take(160).collect(), digest(public_key.as_bytes())),
                ))
            },
            Operation::Snapshot {} => self.coarse(
                principal,
                |g| matches!(g, Grant::Snapshot),
                ("snapshot", String::new(), String::new(), String::new()),
            ),
            Operation::WalletPublic {} => self.coarse(
                principal,
                |g| matches!(g, Grant::Snapshot),
                ("wallet-public", String::new(), String::new(), String::new()),
            ),
            Operation::RosterDeviceId {} => self.coarse(
                principal,
                |g| matches!(g, Grant::Snapshot),
                ("roster-device-id", String::new(), String::new(), String::new()),
            ),
            Operation::Documents { persona } => self.coarse(
                principal,
                |g| matches!(g, Grant::Snapshot),
                ("documents", persona.clone().unwrap_or_default(), String::new(), String::new()),
            ),
            Operation::TakePersonaDocument { .. } => self.coarse(
                principal,
                |g| matches!(g, Grant::Snapshot),
                ("take-persona-document", String::new(), String::new(), String::new()),
            ),
            Operation::SharedKey { profile, salt, act } => {
                use custody_wire::contract::SharedKeyAct;
                let profile = profile.clone().unwrap_or_else(|| current.clone());
                let release = releasable(Source::Persona, &profile, &salt.0);
                let allowed = match act {
                    SharedKeyAct::OpenLogin {} | SharedKeyAct::BringLogin { .. } => release,
                    _ => release.or_else(|| signable(Source::Persona, &profile, &salt.0)),
                };
                let (index, consent) = allowed.ok_or_else(refused)?;
                let (name, detail) = match act {
                    SharedKeyAct::Look {} => ("shared-key-look", &[][..]),
                    SharedKeyAct::OpenLogin {} => ("open-gemini-login", &[][..]),
                    SharedKeyAct::BringLogin { certificate, .. } => ("bring-gemini-login", certificate.expose()),
                    SharedKeyAct::Make {} => ("shared-key-make", &[][..]),
                    SharedKeyAct::Bring { .. } => ("shared-key-bring", &[][..]),
                    SharedKeyAct::Choose { public_key } => ("shared-key-choose", &public_key.0[..]),
                };
                Ok((index, consent, (name, profile, salts_digest(std::slice::from_ref(salt)), digest(detail))))
            },
            Operation::SharedKeys { persona } => self.coarse(
                principal,
                |g| matches!(g, Grant::Wallet { .. }),
                ("shared-keys", persona.clone(), String::new(), String::new()),
            ),
            Operation::TakeSharedKey { persona, copy } => self.coarse(
                principal,
                |g| matches!(g, Grant::Wallet { .. }),
                ("shared-key-take", persona.clone(), String::new(), digest(&copy.0)),
            ),
            Operation::MakeRefresh { device_id } => self.coarse(
                principal,
                |g| matches!(g, Grant::Wallet { .. }),
                ("refresh-make", String::new(), device_id.clone(), String::new()),
            ),
            Operation::InstallRefresh { message } => self.coarse(
                principal,
                |g| matches!(g, Grant::Wallet { .. }),
                ("refresh-install", String::new(), String::new(), digest(&message.0)),
            ),
            Operation::PublicKey { source, profile } => {
                let profile = profile.clone().unwrap_or_else(|| current.clone());
                let found = grants().find_map(|(index, grant)| match grant {
                    Grant::Release {
                        profile: scope,
                        source: from,
                        ..
                    }
                    | Grant::Attest {
                        profile: scope,
                        source: from,
                        ..
                    } if from.matches(*source) && scope.covers(&profile, &current) => Some(index),
                    _ => None,
                });
                found
                    .map(|index| {
                        (
                            index,
                            Consent::None,
                            ("public-key", profile, String::new(), String::new()),
                        )
                    })
                    .ok_or_else(refused)
            },
            Operation::Intent { intent, payload } => self.coarse(
                principal,
                |g| matches!(g, Grant::Manage { .. }),
                (
                    "intent",
                    current.clone(),
                    intent.chars().take(64).collect(),
                    digest(&payload.0),
                ),
            ),
            Operation::SeatPersona { profile, .. } => self.coarse(
                principal,
                |g| matches!(g, Grant::Manage { .. }),
                ("seat-persona", profile.clone(), String::new(), String::new()),
            ),
            Operation::HasProfile { profile } => self.coarse(
                principal,
                |g| matches!(g, Grant::Manage { .. }),
                ("has-profile", profile.clone(), String::new(), String::new()),
            ),
            Operation::ChangePassphrase { .. } => self.coarse(
                principal,
                |g| matches!(g, Grant::Manage { .. }),
                (
                    "change-passphrase",
                    current.clone(),
                    String::new(),
                    String::new(),
                ),
            ),
            Operation::VaultCommand {
                profile,
                command,
                args,
            } => {
                let mut hasher = blake3::Hasher::new();
                for arg in args {
                    hasher.update(&(arg.len() as u64).to_le_bytes());
                    hasher.update(arg.as_bytes());
                }
                self.coarse(
                    principal,
                    |g| matches!(g, Grant::Manage { .. }),
                    (
                        "vault-command",
                        profile.clone(),
                        command.chars().take(64).collect(),
                        hasher.finalize().to_hex().to_string(),
                    ),
                )
            },
            Operation::EpochKeys { persona, keys, .. } => {
                let contexts = keys
                    .iter()
                    .map(|k| k.context.as_str())
                    .collect::<Vec<_>>()
                    .join(",");
                self.coarse(
                    principal,
                    |g| matches!(g, Grant::Wallet { .. }),
                    (
                        "epoch-keys",
                        persona.clone(),
                        contexts.chars().take(160).collect(),
                        String::new(),
                    ),
                )
            },
            Operation::StationGrant { request, .. } => self.coarse(
                principal,
                |g| matches!(g, Grant::Wallet { .. }),
                (
                    "station-grant",
                    String::new(),
                    String::new(),
                    digest(request.to_string().as_bytes()),
                ),
            ),
            Operation::RevokeDevice { device_id } => self.coarse(
                principal,
                |g| matches!(g, Grant::Wallet { .. }),
                (
                    "revoke-device",
                    String::new(),
                    device_id.clone(),
                    String::new(),
                ),
            ),
            Operation::Payload {
                profile,
                persona,
                content_hash,
                ..
            } => self.coarse(
                principal,
                |g| matches!(g, Grant::Payload { .. }),
                (
                    "payload",
                    profile.clone(),
                    persona.clone(),
                    content_hash.clone(),
                ),
            ),
            Operation::Status {}
            | Operation::Lock {}
            | Operation::Unlock { .. }
            | Operation::Revoke { .. } => Err(refused()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn gate(
        &mut self,
        session: SessionId,
        request: u64,
        principal: &Principal,
        requester: Peer,
        grant: usize,
        consent: Consent,
        summary: Summary,
        deferred: Deferred,
        now: Instant,
        effects: &mut Effects,
    ) -> Option<Outcome> {
        let approved = match consent {
            Consent::None => true,
            Consent::PerGeneration => {
                if self.consented.contains(&(principal.name.clone(), grant, self.generation)) {
                    true
                } else {
                    false
                }
            },
            Consent::PerOperation => false,
        };
        if approved {
            return Some(self.execute(deferred, effects));
        }
        if self.config.consent == ConsentMode::Deny {
            return Some(Outcome::refused("consent-unavailable"));
        }
        if self.queue.len() >= limits::MAX_QUEUED_OPERATIONS
            || self.queue.iter().filter(|p| p.session == session).count()
                >= MAX_PETITIONS_PER_SESSION
        {
            return Some(Outcome::refused("consent-busy"));
        }
        let (operation, profile, namespace, payload_digest) = summary;
        let petition_nonce = match crate::nonce() {
            Ok(nonce) => nonce,
            Err(error) => return Some(Outcome::refused(error.0)),
        };
        let mut hasher = blake3::Hasher::new();
        for part in [
            self.instance.as_bytes(),
            petition_nonce.as_bytes(),
            &self.generation.to_le_bytes(),
            principal.name.as_bytes(),
            &request.to_le_bytes(),
            operation.as_bytes(),
            profile.as_bytes(),
            namespace.as_bytes(),
            payload_digest.as_bytes(),
        ] {
            hasher.update(&(part.len() as u64).to_le_bytes());
            hasher.update(part);
        }
        let digest = hasher.finalize().to_hex().to_string();
        let petition = Petition {
            request,
            digest: digest.clone(),
            generation: self.generation,
            principal: principal.name.clone(),
            operation: operation.to_string(),
            profile,
            namespace,
            payload_digest,
            expires_in_ms: limits::CONSENT.as_millis() as u64,
        };
        self.queue.push_back(Pending {
            session,
            request,
            digest,
            generation: self.generation,
            deadline: now + limits::CONSENT,
            principal: principal.name.clone(),
            grant,
            consent,
            requester,
            summary: petition,
            deferred,
        });
        self.promote(effects);
        None
    }
}
