use std::collections::BTreeMap;

use chirograph::{
    AdvertisedAction, BoundsRelationship, CachePolicy, CacheRetention, ContentHash,
    EndpointDescriptor, IntentInvocation, IntentResult, PresentationBinding,
    PresentationCapability, PresentationCodec, PresentationKey, PresentationManifest,
    PresentationOffer, PresentationSemantics, ProjectionOffer, ProjectionRequest,
    ProjectionSession, ProjectionSnapshot, ProtocolVersion, ResourceRequest, ResourceResponse,
    SemanticRole,
};
use graphshell_endpoint::{IntentSink, PresentationSource, ProjectionCatalog, ProjectionSource};
use sceno::{
    Arrangement, Footprint, InstanceId, ProjectedItem, Rect, Representation, Scene, Score, Size2,
    SourceRef, Transform2, Vec2,
};
use scenotime::{Revision, SceneEpoch, SceneSnapshot};

use crate::cards::{ModelCard, Target, model};
use crate::carrier::{Carrier, Pairing};
use crate::intents::*;
use crate::join::{Effect, Flow, Terms};
use crate::join_cards::{self, MACHINE_FIELD};
use crate::state::{Reply, Request, State};

pub const SURFACE_SESSION: &str = "native:dramatis";

pub trait Custody {
    fn send(&mut self, request: Request);
    fn drain(&mut self) -> Vec<(Reply, bool)>;
}

impl<C: Custody + ?Sized> Custody for Box<C> {
    fn send(&mut self, request: Request) {
        (**self).send(request);
    }
    fn drain(&mut self) -> Vec<(Reply, bool)> {
        (**self).drain()
    }
}

#[derive(Debug)]
pub enum SurfaceError {
    WrongSession,
    MissingResource,
    Serialize(serde_json::Error),
    InvalidSnapshot(String),
}

impl std::fmt::Display for SurfaceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WrongSession => f.write_str("request names another projection session"),
            Self::MissingResource => f.write_str("resource was not disclosed by this session"),
            Self::Serialize(e) => write!(f, "card serialization failed: {e}"),
            Self::InvalidSnapshot(e) => write!(f, "surface snapshot is invalid: {e}"),
        }
    }
}

impl std::error::Error for SurfaceError {}

struct Joining {
    pairing: Box<dyn Pairing>,
    carrier: Box<dyn Carrier>,
    flow: Flow,
}

impl Joining {
    fn dispatch(&mut self) {
        for effect in self.flow.take() {
            match effect {
                Effect::Step(call) => self.pairing.step(call),
                Effect::Ask(ask) => self.carrier.ask(ask),
            }
        }
    }
}

fn system_ms() -> u64 {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    u64::try_from(since.unwrap_or_default().as_millis()).unwrap_or(u64::MAX)
}

const WIDTH: f32 = 360.0;
const HEIGHT: f32 = 136.0;
const GAP: f32 = 16.0;

pub struct DramatisSurface<C: Custody> {
    custody: C,
    state: State,
    session: ProjectionSession,
    epoch: u64,
    revision: u64,
    last: Option<Vec<ModelCard>>,
    resources: BTreeMap<ContentHash, Vec<u8>>,
    joining: Option<Joining>,
    clock: fn() -> u64,
}

impl<C: Custody> DramatisSurface<C> {
    pub fn new(custody: C) -> Self {
        Self {
            custody,
            state: State::default(),
            session: ProjectionSession(SURFACE_SESSION.to_string()),
            epoch: 1,
            revision: 1,
            last: None,
            resources: BTreeMap::new(),
            joining: None,
            clock: system_ms,
        }
    }

    /// Lets this surface join machines: custody's steps through `pairing`, their messages
    /// through `carrier` (machine joining D50).
    #[must_use]
    pub fn with_join(
        mut self,
        pairing: Box<dyn Pairing>,
        carrier: Box<dyn Carrier>,
        terms: Terms,
    ) -> Self {
        self.joining = Some(Joining {
            pairing,
            carrier,
            flow: Flow::new(terms),
        });
        self
    }

    #[must_use]
    pub fn with_clock(mut self, clock: fn() -> u64) -> Self {
        self.clock = clock;
        self
    }

    pub fn session(&self) -> ProjectionSession {
        self.session.clone()
    }

    pub fn request(&self) -> ProjectionRequest {
        ProjectionRequest {
            version: ProtocolVersion::V1,
            session: self.session(),
            score: Score::new(Arrangement::Spiral(Default::default())),
        }
    }

    pub fn state(&self) -> &State {
        &self.state
    }

    pub fn pump(&mut self) {
        for (reply, owned) in self.custody.drain() {
            if owned {
                self.state.adopt(reply);
            } else if !self.state.busy {
                self.state.adopt_refresh(reply);
            }
        }
        let now = (self.clock)();
        if let Some(joining) = &mut self.joining {
            for made in joining.pairing.drain() {
                joining.flow.made(made, now);
            }
            for event in joining.carrier.drain() {
                joining.flow.carried(event, now);
            }
            joining.dispatch();
        }
    }

    fn observe(&mut self) -> Vec<ModelCard> {
        self.pump();
        let mut cards = model(&self.state);
        if let (Some(joining), Some(snapshot)) = (&self.joining, &self.state.snapshot) {
            let locked = snapshot.lock == dramatis::view::VaultLockView::Locked;
            let in_use = self.state.selected_profile().is_some();
            cards.extend(join_cards::cards(&joining.flow, locked, in_use));
        }
        if self.last.as_ref().is_some_and(|last| last != &cards) {
            self.revision = self.revision.saturating_add(1);
        }
        self.last = Some(cards.clone());
        cards
    }

    fn build(&mut self) -> Result<ProjectionSnapshot, SurfaceError> {
        let cards = self.observe();
        let mut scene = Scene::new();
        let mut presentation = PresentationManifest::default();
        let mut resources = BTreeMap::new();
        for (index, model) in cards.iter().enumerate() {
            let source = scene.intern_source(SourceRef::new("dramatis", model.key.clone()));
            scene.items.push(ProjectedItem {
                source,
                space: Scene::WORLD,
                transform: Transform2::translation(0.0, index as f32 * (HEIGHT + GAP)),
                footprint: Footprint::Rect {
                    size: Size2::new(WIDTH, HEIGHT),
                },
                representation: Representation::Card,
                layer: 0,
                visible: true,
                hit: None,
                channels: Vec::new(),
            });
            let bytes = serde_json::to_vec(&model.card).map_err(SurfaceError::Serialize)?;
            let resource = ContentHash::of(&bytes);
            let key = PresentationKey(format!("dramatis:card:{index}"));
            presentation.bindings.push(PresentationBinding {
                instance: InstanceId(index as u32),
                key: key.clone(),
            });
            presentation.offers.insert(
                key,
                vec![PresentationOffer {
                    codec: PresentationCodec::PortableCardV1,
                    resource,
                    byte_size: bytes.len() as u64,
                    requires: PresentationCapability::PortableCard,
                    semantics: PresentationSemantics {
                        label: model.card.title.clone(),
                        role: SemanticRole::Article,
                        bounds: BoundsRelationship::FillFootprint,
                        actions: model.actions.clone(),
                    },
                }],
            );
            resources.insert(resource, bytes);
        }
        scene.bounds = if cards.is_empty() {
            Rect::new(Vec2::new(0.0, 0.0), Size2::new(0.0, 0.0))
        } else {
            let rows = cards.len() as f32;
            Rect::new(
                Vec2::new(0.0, 0.0),
                Size2::new(WIDTH, rows * HEIGHT + (rows - 1.0) * GAP),
            )
        };
        scene.generation = self.revision;
        let scene =
            SceneSnapshot::from_dense(SceneEpoch(self.epoch), Revision(self.revision), scene)
                .map_err(|error| SurfaceError::InvalidSnapshot(format!("{error:?}")))?;
        self.resources = resources;
        Ok(ProjectionSnapshot {
            version: ProtocolVersion::V1,
            session: self.session(),
            scene,
            presentation,
            cache_policy: CachePolicy {
                retention: CacheRetention::MemoryOnly,
                expires_at_ms: None,
                purge_on_revocation: true,
            },
        })
    }

    fn request_for(
        &self,
        card: &ModelCard,
        action: &AdvertisedAction,
    ) -> Result<Request, String> {
        match (action.intent.0.as_str(), &card.target) {
            (RECONNECT_INTENT, Target::Status) => Ok(Request::Refresh),
            (UNLOCK_INTENT, Target::Vault) => Ok(Request::Unlock),
            (LOCK_INTENT, Target::Vault) => Ok(Request::Lock),
            (CREATE_WITH_WORDS_INTENT, Target::Vault) => Ok(Request::CreateWithWords),
            (RESTORE_FROM_WORDS_INTENT, Target::Vault) => Ok(Request::RestoreFromWords),
            (CHANGE_PASSPHRASE_INTENT, Target::Authentication) => Ok(Request::ChangePassphrase),
            (CHOOSE_PERSONA_INTENT, Target::Persona(id)) => Ok(Request::Select(id.clone())),
            _ => Err("that action does not belong to this card".into()),
        }
    }

    /// A join's own actions, which go to the flow and not to the custody worker.
    fn join_intent(&mut self, intent: &str, payload: &[u8]) -> Option<Result<(), String>> {
        let now = (self.clock)();
        let persona = self.state.snapshot.as_ref().and_then(|snapshot| {
            let chosen = snapshot.roster.entries.iter().find(|entry| entry.chosen);
            chosen.map(|entry| entry.display_name.clone())
        });
        let joining = self.joining.as_mut()?;
        let flow = &mut joining.flow;
        let done = match intent {
            ADD_MACHINE_INTENT => match persona {
                Some(persona) => flow.add_machine(now, &persona),
                None => Err("choose a persona first"),
            },
            LOOK_NEARBY_INTENT => {
                flow.look();
                Ok(())
            },
            JOIN_NEARBY_INTENT => {
                let chosen: Result<BTreeMap<String, String>, _> = chirograph::wire::decode(payload);
                match chosen.ok().and_then(|mut fields| fields.remove(MACHINE_FIELD)) {
                    Some(machine) => flow.join_nearby(&machine),
                    None => Err("choose a machine"),
                }
            },
            JOIN_TICKET_INTENT => flow.join_by_ticket(),
            CODES_MATCH_INTENT => flow.codes_match(),
            CANCEL_JOIN_INTENT => {
                flow.cancel();
                Ok(())
            },
            _ => return None,
        };
        joining.dispatch();
        Some(done.map_err(str::to_string))
    }
}

impl<C: Custody> ProjectionCatalog for DramatisSurface<C> {
    fn describe(&self) -> EndpointDescriptor {
        EndpointDescriptor {
            label: "Dramatis".to_string(),
            projections: vec![ProjectionOffer {
                label: "Personae and vault".to_string(),
                request: self.request(),
            }],
        }
    }
}

impl<C: Custody> ProjectionSource for DramatisSurface<C> {
    type Error = SurfaceError;

    fn snapshot(&mut self, request: ProjectionRequest) -> Result<ProjectionSnapshot, Self::Error> {
        if request.session != self.session || request.version.major != ProtocolVersion::V1.major {
            return Err(SurfaceError::WrongSession);
        }
        self.build()
    }
}

impl<C: Custody> PresentationSource for DramatisSurface<C> {
    type Error = SurfaceError;

    fn resource(&mut self, request: ResourceRequest) -> Result<ResourceResponse, Self::Error> {
        if request.session != self.session {
            return Err(SurfaceError::WrongSession);
        }
        let bytes = self
            .resources
            .get(&request.resource)
            .ok_or(SurfaceError::MissingResource)?
            .clone();
        Ok(ResourceResponse {
            session: request.session,
            resource: request.resource,
            bytes,
        })
    }
}

impl<C: Custody> IntentSink for DramatisSurface<C> {
    type Error = SurfaceError;

    fn invoke(&mut self, intent: IntentInvocation) -> Result<IntentResult, Self::Error> {
        if intent.session != self.session {
            return Err(SurfaceError::WrongSession);
        }
        let cards = self.observe();
        if intent.observed_epoch != SceneEpoch(self.epoch)
            || intent.observed_revision != Revision(self.revision)
        {
            return Ok(IntentResult::stale(
                SceneEpoch(self.epoch),
                Revision(self.revision),
            ));
        }
        let Some(card) = cards.get(intent.target.0 as usize) else {
            return Ok(IntentResult::Rejected {
                reason: "intent target is not in the disclosed scene".into(),
            });
        };
        let Some(action) = card.actions.iter().find(|a| a.intent.0 == intent.intent) else {
            return Ok(IntentResult::Rejected {
                reason: "intent was not advertised for the selected card".into(),
            });
        };
        if action.input_form.is_none() && !intent.payload.is_empty() {
            return Ok(IntentResult::Rejected {
                reason: "this action takes no payload".into(),
            });
        }
        if matches!(card.target, Target::Machines | Target::Join) {
            return Ok(match self.join_intent(&intent.intent, &intent.payload) {
                Some(Ok(())) => IntentResult::Accepted,
                Some(Err(reason)) => IntentResult::Rejected { reason },
                None => IntentResult::Rejected {
                    reason: "joining is not available in this host".into(),
                },
            });
        }
        let request = match self.request_for(card, action) {
            Ok(request) => request,
            Err(reason) => return Ok(IntentResult::Rejected { reason }),
        };
        self.state.queue(request);
        match self.state.request.take() {
            Some(request) => {
                self.custody.send(request);
                Ok(IntentResult::Accepted)
            },
            None => Ok(IntentResult::Rejected {
                reason: "another request is waiting for Djinn".into(),
            }),
        }
    }
}
