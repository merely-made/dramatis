use serde::{Deserialize, Serialize};

use crate::contract::{Answer, Operation, Outcome};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaceView {
    pub profile: String,
    pub stored: bool,
    pub principals: Vec<String>,
    pub actions: Vec<String>,
    #[serde(default)]
    pub force_command: Option<String>,
    #[serde(default)]
    pub source_address: Option<String>,
}

impl FaceView {
    pub fn operation(profile: &str) -> Operation {
        Operation::VaultCommand {
            profile: profile.into(),
            command: "face".into(),
            args: vec!["--json".into()],
        }
    }

    pub fn from_outcome(outcome: &Outcome) -> Result<Self, String> {
        match outcome {
            Outcome::Success { answer: Answer::VaultOutput { text } } => {
                serde_json::from_str(text.trim()).map_err(|error| format!("face answer: {error}"))
            },
            Outcome::Success { .. } => Err("unexpected custodian answer".into()),
            Outcome::Refused { code } | Outcome::Degraded { code, .. } | Outcome::Unknown { code } => {
                Err(format!("the custodian did not answer the face: {code}"))
            },
        }
    }

    pub fn principals(outcome: &Outcome) -> Result<Vec<String>, String> {
        Self::from_outcome(outcome).map(|face| face.principals)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(text: &str) -> Outcome {
        Outcome::Success { answer: Answer::VaultOutput { text: text.into() } }
    }

    #[test]
    fn reads_the_principals_from_the_json_answer() {
        let json = r#"{"profile":"work","stored":true,"principals":["a","b"],"actions":["ssh.login"],"force_command":null,"source_address":null}
"#;
        assert_eq!(FaceView::principals(&text(json)).unwrap(), ["a", "b"]);
        assert!(FaceView::from_outcome(&text("face: \"work\"\n  principals: a")).is_err());
        assert!(FaceView::principals(&Outcome::refused("denied")).is_err());
    }

    #[test]
    fn the_operation_is_the_face_command_asking_for_json() {
        assert!(matches!(
            FaceView::operation("work"),
            Operation::VaultCommand { ref command, ref args, .. } if command == "face" && args.as_slice() == ["--json"]
        ));
    }
}
