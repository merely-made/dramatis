use std::time::{Duration, Instant};

use windows::Security::Credentials::UI::{UserConsentVerificationResult, UserConsentVerifier, UserConsentVerifierAvailability};
use windows::Win32::Foundation::HWND;
use windows::Win32::System::WinRT::{IUserConsentVerifierInterop, RO_INIT_MULTITHREADED, RoInitialize};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DestroyWindow, DispatchMessageW, MSG, PM_REMOVE, PeekMessageW, TranslateMessage, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW,
    WS_EX_TOPMOST, WS_POPUP, WS_VISIBLE,
};
use windows::core::{HSTRING, factory, w};
use windows_future::{AsyncStatus, IAsyncOperation};

use crate::consent::{Mechanism, message};
use crate::core::Prompt;

pub struct Hello;

struct Window {
    owner: HWND,
}

pub fn desktop_available() -> bool {
    use windows_sys::Win32::System::StationsAndDesktops::{GetProcessWindowStation, GetUserObjectInformationW, UOI_FLAGS, USEROBJECTFLAGS};
    const WSF_VISIBLE: u32 = 1;
    unsafe {
        let station = GetProcessWindowStation();
        if station.is_null() {
            return false;
        }
        let mut flags: USEROBJECTFLAGS = std::mem::zeroed();
        let mut needed = 0u32;
        let read = GetUserObjectInformationW(station, UOI_FLAGS, (&raw mut flags).cast(), std::mem::size_of::<USEROBJECTFLAGS>() as u32, &mut needed);
        read != 0 && flags.dwFlags & WSF_VISIBLE != 0
    }
}

impl Window {
    pub fn new() -> Result<Self, String> {
        unsafe { RoInitialize(RO_INIT_MULTITHREADED) }.map_err(|e| format!("start the Windows Runtime: {e}"))?;
        let owner = unsafe {
            CreateWindowExW(
                WS_EX_TOOLWINDOW | WS_EX_TOPMOST | WS_EX_NOACTIVATE,
                w!("STATIC"),
                w!("Djinn custodian consent"),
                WS_POPUP | WS_VISIBLE,
                -32000,
                -32000,
                1,
                1,
                None,
                None,
                None,
                None,
            )
        }
        .map_err(|e| format!("create the owner window: {e}"))?;
        Ok(Self { owner })
    }

    fn ask(&self, text: &str, within: Duration) -> windows::core::Result<bool> {
        let available = UserConsentVerifier::CheckAvailabilityAsync()?.join()?;
        if available != UserConsentVerifierAvailability::Available {
            return Ok(false);
        }
        let interop = factory::<UserConsentVerifier, IUserConsentVerifierInterop>()?;
        let operation: IAsyncOperation<UserConsentVerificationResult> = unsafe { interop.RequestVerificationForWindowAsync(self.owner, &HSTRING::from(text)) }?;
        let until = Instant::now() + within;
        while operation.Status()? == AsyncStatus::Started {
            if Instant::now() >= until {
                let _ = operation.Cancel();
                return Ok(false);
            }
            self.pump();
            std::thread::sleep(Duration::from_millis(50));
        }
        Ok(operation.GetResults()? == UserConsentVerificationResult::Verified)
    }

    fn pump(&self) {
        let mut message = MSG::default();
        while unsafe { PeekMessageW(&mut message, None, 0, 0, PM_REMOVE) }.as_bool() {
            unsafe {
                let _ = TranslateMessage(&message);
                DispatchMessageW(&message);
            }
        }
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        let _ = unsafe { DestroyWindow(self.owner) };
    }
}

impl Mechanism for Hello {
    fn present(&self, prompt: &Prompt) -> bool {
        if !desktop_available() {
            return false;
        }
        let petition = &prompt.petition;
        let ask = Window::new().and_then(|owner| owner.ask(&message(petition), Duration::from_millis(petition.expires_in_ms)).map_err(|e| e.to_string()));
        ask.unwrap_or(false)
    }
}
