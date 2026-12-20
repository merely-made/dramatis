use super::{Applied, Confinement};

pub mod consent;
pub mod envelope;

pub use consent::Presence;

unsafe extern "C" {
    fn ptrace(request: libc::c_int, pid: libc::pid_t, addr: *mut libc::c_char, data: libc::c_int) -> libc::c_int;
    fn csops(pid: libc::pid_t, ops: libc::c_uint, useraddr: *mut libc::c_void, usersize: libc::size_t) -> libc::c_int;
}

const PT_DENY_ATTACH: libc::c_int = 31;
const CS_OPS_STATUS: libc::c_uint = 0;
const CS_VALID: u32 = 0x1;
const CS_GET_TASK_ALLOW: u32 = 0x4;
const CS_RUNTIME: u32 = 0x1_0000;

pub fn confine(plan: &Confinement) -> Result<Applied, String> {
    let mut applied = Applied::default();
    unsafe {
        let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        if libc::setrlimit(libc::RLIMIT_CORE, &none) != 0 {
            return Err(format!("no core files: {}", std::io::Error::last_os_error()));
        }
        if ptrace(PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) != 0 {
            return Err(format!("deny attach: {}", std::io::Error::last_os_error()));
        }
    }
    applied.notes.push("no core files, debugger attachment denied".into());
    let mut flags: u32 = 0;
    let rc = unsafe { csops(0, CS_OPS_STATUS, (&mut flags as *mut u32).cast(), 4) };
    let hardened = rc == 0 && flags & CS_VALID != 0 && flags & CS_RUNTIME != 0 && flags & CS_GET_TASK_ALLOW == 0;
    if hardened {
        applied.notes.push("signed with the hardened runtime".into());
    } else if plan.required {
        return Err("protected mode requires a valid hardened-runtime signature without get-task-allow".into());
    } else {
        applied.notes.push(format!("not hardened-runtime signed (code-signing flags {flags:#x}); development only"));
    }
    if plan.envelope {
        applied.notes.push("data-protection Keychain envelope installed".into());
    } else if plan.required {
        return Err("protected mode requires the data-protection Keychain envelope (the configuration names none)".into());
    } else {
        applied.notes.push("no Keychain envelope; development only".into());
    }
    Ok(applied)
}
