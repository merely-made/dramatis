use serde::{Deserialize, Serialize};

use crate::secret::Bytes;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum UnassociatedAction {
    Create { owner: String },
    Sign { owner: String, public_key: Bytes, message: Bytes },
}
