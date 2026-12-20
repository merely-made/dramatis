use windows_sys::Win32::System::Threading::{
    ProcessDynamicCodePolicy, ProcessExtensionPointDisablePolicy, ProcessImageLoadPolicy,
    SetProcessMitigationPolicy,
};

use super::{Applied, Confinement};

pub fn confine(plan: &Confinement) -> Result<Applied, String> {
    let mut applied = Applied::default();
    for (policy, flags, name) in [
        (ProcessExtensionPointDisablePolicy, 0b1u32, "extension points disabled"),
        (ProcessImageLoadPolicy, 0b111u32, "remote and low-label image loads refused"),
        (ProcessDynamicCodePolicy, 0b1u32, "dynamic code prohibited"),
    ] {
        let ok = unsafe { SetProcessMitigationPolicy(policy, (&flags as *const u32).cast(), 4) } != 0;
        if ok {
            applied.notes.push(name.into());
        } else if plan.required {
            return Err(format!("{name}: {}", std::io::Error::last_os_error()));
        } else {
            applied.notes.push(format!("{name}: not applied"));
        }
    }
    Ok(applied)
}
