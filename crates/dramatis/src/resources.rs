use serde::{Deserialize, Serialize};

use crate::subject::SubjectRef;
pub use crate::validation::ValidationError;
use crate::validation::{nonempty, require, validated_deserialize};

pub const SUBJECT_RESOURCE_ASSOCIATION_SCHEMA: &str = "dramatis.subject-resource-association/v1";

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ResourceRef {
    pub domain: String,
    pub id: String,
    pub revision: String,
}

validated_deserialize!(ResourceRef {
    domain: String,
    id: String,
    revision: String
});

impl ResourceRef {
    pub fn new(domain: String, id: String, revision: String) -> Result<Self, ValidationError> {
        let value = Self {
            domain,
            id,
            revision,
        };
        value.validate()?;
        Ok(value)
    }

    pub fn validate(&self) -> Result<(), ValidationError> {
        nonempty(&self.domain, "resource.domain")?;
        nonempty(&self.id, "resource.id")?;
        nonempty(&self.revision, "resource.revision")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum SubjectResourceRelationship {
    About,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SubjectResourceAssociation {
    pub schema: String,
    pub subject: SubjectRef,
    pub resource: ResourceRef,
    pub relationship: SubjectResourceRelationship,
}

validated_deserialize!(SubjectResourceAssociation {
    schema: String,
    subject: SubjectRef,
    resource: ResourceRef,
    relationship: SubjectResourceRelationship,
});

impl SubjectResourceAssociation {
    pub fn about(subject: SubjectRef, resource: ResourceRef) -> Self {
        Self {
            schema: SUBJECT_RESOURCE_ASSOCIATION_SCHEMA.into(),
            subject,
            resource,
            relationship: SubjectResourceRelationship::About,
        }
    }

    pub fn new(
        subject: SubjectRef,
        resource: ResourceRef,
        relationship: SubjectResourceRelationship,
    ) -> Result<Self, ValidationError> {
        let value = Self {
            schema: SUBJECT_RESOURCE_ASSOCIATION_SCHEMA.into(),
            subject,
            resource,
            relationship,
        };
        value.validate()?;
        Ok(value)
    }

    pub fn validate(&self) -> Result<(), ValidationError> {
        require(
            self.schema == SUBJECT_RESOURCE_ASSOCIATION_SCHEMA,
            "association.schema",
            "unsupported schema",
        )?;
        self.resource.validate()
    }
}

#[cfg(test)]
#[path = "resources_tests.rs"]
mod tests;
