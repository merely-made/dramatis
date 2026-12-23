use castellan_client::custody::CustodyRefusal;
use personae::ProfileId;
use personae::recovery_phrase::{RecoveryPhrase, ShownPhrase};
use zeroize::Zeroizing;

use crate::keeper::Keeper;

const TRIES: usize = 3;

fn refused(reason: &str) -> CustodyRefusal {
    CustodyRefusal::Refused { reason: reason.into() }
}

fn cancelled() -> CustodyRefusal {
    refused("Cancelled. No persona was made.")
}

fn ask(keeper: &Keeper, message: &str) -> Result<Zeroizing<String>, CustodyRefusal> {
    match keeper.ui().ask_recovery_words(message) {
        Ok(Some(words)) => Ok(words),
        Ok(None) => Err(cancelled()),
        Err(_) => Err(refused("No window could be opened here to ask for the words.")),
    }
}

fn name(keeper: &Keeper, given: &str, message: &str) -> Result<String, CustodyRefusal> {
    if !given.trim().is_empty() {
        return Ok(given.into());
    }
    match keeper.ui().ask_persona_name(message) {
        Ok(Some(name)) if name.trim().is_empty() => Err(refused("A persona needs a name. No persona was made.")),
        Ok(Some(name)) => Ok(name),
        Ok(None) => Err(cancelled()),
        Err(_) => Err(refused("No window could be opened here to ask for a name.")),
    }
}

pub(crate) fn create(
    keeper: &Keeper,
    profile: &ProfileId,
    display_name: &str,
) -> Result<[u8; 32], CustodyRefusal> {
    let display_name = &name(keeper, display_name, "Name the new persona.")?;
    let mut shown = ShownPhrase::make();
    for _ in 0..TRIES {
        let words: Vec<_> = shown.words().collect();
        match keeper.ui().show_recovery_words(&words) {
            Ok(true) => {},
            Ok(false) => return Err(cancelled()),
            Err(_) => return Err(refused("No window could be opened here to show the words.")),
        }
        let [first, second, third] = shown.asked();
        let typed = ask(
            keeper,
            &format!("Type words {first}, {second} and {third} from your list, with spaces between them."),
        )?;
        let mut typed = typed.split_whitespace();
        let answers = [(); 3].map(|()| typed.next().unwrap_or_default());
        let answers = if typed.next().is_some() { [""; 3] } else { answers };
        match shown.confirm(answers) {
            Ok(phrase) => return keeper.host().seat_persona(profile, display_name, &phrase),
            Err(again) => shown = again,
        }
    }
    Err(refused("The words typed back did not match. No persona was made."))
}

pub(crate) fn restore(
    keeper: &Keeper,
    profile: &ProfileId,
    display_name: &str,
) -> Result<[u8; 32], CustodyRefusal> {
    let display_name = &name(keeper, display_name, "Name the persona on this computer.")?;
    let mut message = "Type the 12 words of the persona to restore, with spaces between them.".to_string();
    for _ in 0..TRIES {
        let typed = ask(keeper, &message)?;
        match RecoveryPhrase::parse(&typed) {
            Ok(phrase) => return keeper.host().seat_persona(profile, display_name, &phrase),
            Err(error) => message = format!("That did not work: {error}. Type the 12 words again."),
        }
    }
    Err(refused("The words did not check. Nothing was restored."))
}
