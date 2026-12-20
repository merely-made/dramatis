use personae::IdentityError;

pub enum UnlockMethod<'a> {
    Passphrase(&'a [u8]),
    OsPresence(OsPresence),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UnlockMethods {
    pub passphrase: bool,
    pub os_presence: bool,
}

impl UnlockMethods {
    pub fn any(&self) -> bool {
        self.passphrase || self.os_presence
    }
}

pub struct OsPresence {
    _minted: (),
}

impl OsPresence {
    #[cfg(any(test, all(windows, feature = "os-presence")))]
    pub(crate) fn mint() -> Self {
        Self { _minted: () }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PresenceAvailability {
    Available,
    Unavailable(String),
}

impl PresenceAvailability {
    pub fn is_available(&self) -> bool {
        matches!(self, Self::Available)
    }
}

pub fn presence_availability() -> PresenceAvailability {
    imp::availability()
}

pub fn verify_presence(message: &str) -> Result<OsPresence, IdentityError> {
    imp::verify(None, message)
}

pub fn verify_presence_for_window(
    window: isize,
    message: &str,
) -> Result<OsPresence, IdentityError> {
    imp::verify(Some(window), message)
}

#[cfg(all(windows, feature = "os-presence"))]
mod imp {
    use windows::Security::Credentials::UI::{
        UserConsentVerificationResult, UserConsentVerifier, UserConsentVerifierAvailability,
    };
    use windows::Win32::Foundation::HWND;
    use windows::Win32::System::WinRT::IUserConsentVerifierInterop;
    use windows::core::{HSTRING, Interface};

    use super::{OsPresence, PresenceAvailability};
    use personae::IdentityError;

    pub(super) fn availability() -> PresenceAvailability {
        match UserConsentVerifier::CheckAvailabilityAsync().and_then(|op| op.join()) {
            Ok(UserConsentVerifierAvailability::Available) => PresenceAvailability::Available,
            Ok(other) => PresenceAvailability::Unavailable(format!("Windows Hello: {other:?}")),
            Err(error) => PresenceAvailability::Unavailable(format!("Windows Hello: {error}")),
        }
    }

    fn for_window<T: Interface>(
        _typed_like: fn(&HSTRING) -> windows::core::Result<T>,
        window: isize,
        message: &HSTRING,
    ) -> windows::core::Result<T> {
        let interop = windows::core::factory::<UserConsentVerifier, IUserConsentVerifierInterop>()?;
        unsafe {
            interop
                .RequestVerificationForWindowAsync(HWND(window as *mut core::ffi::c_void), message)
        }
    }

    pub(super) fn verify(
        window: Option<isize>,
        message: &str,
    ) -> Result<OsPresence, IdentityError> {
        let message = HSTRING::from(message);
        let operation = match window {
            None => UserConsentVerifier::RequestVerificationAsync(&message),
            Some(window) => for_window(
                UserConsentVerifier::RequestVerificationAsync,
                window,
                &message,
            ),
        };
        let result = operation
            .and_then(|op| op.join())
            .map_err(|error| IdentityError::Backend(format!("Windows Hello: {error}")))?;
        if result == UserConsentVerificationResult::Verified {
            Ok(OsPresence::mint())
        } else {
            Err(IdentityError::Backend(format!(
                "Windows Hello did not verify: {result:?}"
            )))
        }
    }
}

#[cfg(not(all(windows, feature = "os-presence")))]
mod imp {
    use super::{OsPresence, PresenceAvailability};
    use personae::IdentityError;

    fn reason() -> String {
        if cfg!(windows) {
            "built without personae's os-presence feature".to_string()
        } else {
            "no OS presence method on this platform yet".to_string()
        }
    }

    pub(super) fn availability() -> PresenceAvailability {
        PresenceAvailability::Unavailable(reason())
    }

    pub(super) fn verify(
        _window: Option<isize>,
        _message: &str,
    ) -> Result<OsPresence, IdentityError> {
        Err(IdentityError::Backend(reason()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn availability_answers_without_prompting() {
        let answer = presence_availability();
        if let PresenceAvailability::Unavailable(reason) = &answer {
            assert!(!reason.is_empty());
        }
        println!("presence availability: {answer:?}");
    }

    #[cfg(not(all(windows, feature = "os-presence")))]
    #[test]
    fn without_the_gate_presence_is_unavailable_and_never_minted() {
        assert!(!presence_availability().is_available());
        assert!(verify_presence("test").is_err());
    }

    #[test]
    fn no_methods_means_none() {
        assert!(!UnlockMethods::default().any());
        assert!(
            UnlockMethods {
                passphrase: true,
                os_presence: false
            }
            .any()
        );
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PassphraseChangeError {
    Locked,
    Unsupported,
    IncorrectCurrent,
    InvalidNew,
    Storage,
}
