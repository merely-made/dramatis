use std::fs::File;
use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, GENERIC_READ,
    GENERIC_WRITE, GetLastError, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OVERLAPPED, ReadFile, WriteFile};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Threading::CreateEventW;
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
    SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    WaitNamedPipeW,
};

use super::{Connection, Connector, Duplex, Listener};

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

struct Owned(HANDLE);

impl Drop for Owned {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe { CloseHandle(self.0) };
        }
    }
}

fn overlapped(handle: HANDLE, closed: Option<&AtomicBool>, start: impl FnOnce(*mut OVERLAPPED) -> i32) -> std::io::Result<u32> {
    let event = Owned(unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) });
    if event.0.is_null() {
        return Err(std::io::Error::last_os_error());
    }
    let mut operation: OVERLAPPED = unsafe { std::mem::zeroed() };
    operation.hEvent = event.0;
    if start(&mut operation) == 0 {
        let error = unsafe { GetLastError() };
        if error != ERROR_IO_PENDING {
            return Err(std::io::Error::from_raw_os_error(error as i32));
        }
        if closed.is_some_and(|closed| closed.load(Ordering::SeqCst)) {
            unsafe { CancelIoEx(handle, &operation) };
        }
    }
    let mut done = 0u32;
    if unsafe { GetOverlappedResult(handle, &operation, &mut done, 1) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(done)
}

struct PipeStream {
    file: File,
    server: bool,
    closed: Arc<AtomicBool>,
}

impl std::io::Read for PipeStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let handle = self.file.as_raw_handle() as HANDLE;
        let len = buf.len().min(u32::MAX as usize) as u32;
        match overlapped(handle, Some(&self.closed), |op| unsafe { ReadFile(handle, buf.as_mut_ptr(), len, std::ptr::null_mut(), op) }) {
            Ok(read) => Ok(read as usize),
            Err(error) if error.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) => Ok(0),
            Err(error) => Err(error),
        }
    }
}

impl std::io::Write for PipeStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let handle = self.file.as_raw_handle() as HANDLE;
        let len = buf.len().min(u32::MAX as usize) as u32;
        overlapped(handle, Some(&self.closed), |op| unsafe { WriteFile(handle, buf.as_ptr(), len, std::ptr::null_mut(), op) }).map(|n| n as usize)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Duplex for PipeStream {
    fn try_clone_duplex(&self) -> std::io::Result<Box<dyn Duplex>> {
        Ok(Box::new(PipeStream {
            file: self.file.try_clone()?,
            server: self.server,
            closed: Arc::clone(&self.closed),
        }))
    }

    fn shutdown_both(&self) {
        let handle = self.file.as_raw_handle() as HANDLE;
        self.closed.store(true, Ordering::SeqCst);
        unsafe {
            CancelIoEx(handle, std::ptr::null());
            if self.server {
                DisconnectNamedPipe(handle);
            }
        }
    }
}

pub fn owner_pipe_sddl(owner_sid: &str) -> String {
    format!("D:P(A;;GA;;;SY)(A;;GA;;;OW)(A;;GRGW;;;{owner_sid})")
}

pub struct PipeSecurity(*mut core::ffi::c_void);

unsafe impl Send for PipeSecurity {}
unsafe impl Sync for PipeSecurity {}

impl PipeSecurity {
    pub fn from_sddl(sddl: &str) -> std::io::Result<Self> {
        let text = wide(sddl);
        let mut descriptor: *mut core::ffi::c_void = std::ptr::null_mut();
        if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(text.as_ptr(), SDDL_REVISION_1, &mut descriptor, std::ptr::null_mut()) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self(descriptor))
    }

    pub fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }
}

impl Drop for PipeSecurity {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0.cast()) };
    }
}

pub struct NamedPipeListener {
    name: Vec<u16>,
    sddl: String,
    first: std::sync::Mutex<bool>,
}

impl NamedPipeListener {
    pub fn new(name: &str, owner_sid: &str) -> Self {
        Self {
            name: wide(name),
            sddl: owner_pipe_sddl(owner_sid),
            first: std::sync::Mutex::new(true),
        }
    }

    fn create(&self) -> std::io::Result<File> {
        let security = PipeSecurity::from_sddl(&self.sddl)?;
        let attributes = security.attributes();
        let mut first = self.first.lock().unwrap_or_else(|e| e.into_inner());
        let open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | if *first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 };
        let handle = unsafe {
            CreateNamedPipeW(self.name.as_ptr(), open_mode, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, PIPE_UNLIMITED_INSTANCES, 64 * 1024, 64 * 1024, 0, &attributes)
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error());
        }
        *first = false;
        Ok(unsafe { File::from_raw_handle(handle as RawHandle) })
    }
}

impl Listener for NamedPipeListener {
    fn accept(&self) -> std::io::Result<Connection> {
        loop {
            let file = self.create()?;
            let handle = file.as_raw_handle() as HANDLE;
            match overlapped(handle, None, |op| unsafe { ConnectNamedPipe(handle, op) }) {
                Ok(_) => {}
                Err(error) if error.raw_os_error() == Some(ERROR_PIPE_CONNECTED as i32) => {}
                Err(error) => return Err(error),
            }
            match peer_facts::pipe_client_peer(handle) {
                Ok(peer) => {
                    return Ok(Connection {
                        stream: Box::new(PipeStream { file, server: true, closed: Arc::default() }),
                        peer,
                        process: Default::default(),
                    });
                }
                Err(error) => eprintln!("djinn-custodian: refused an unidentified pipe client: {error}"),
            }
        }
    }
}

pub fn admit_identification(sids: &[String]) -> std::io::Result<()> {
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSidToSidW, EXPLICIT_ACCESS_W, GRANT_ACCESS, GetSecurityInfo, NO_MULTIPLE_TRUSTEE,
        SE_KERNEL_OBJECT, SetEntriesInAclW, SetSecurityInfo, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
    };
    use windows_sys::Win32::Security::{ACL, DACL_SECURITY_INFORMATION, NO_INHERITANCE, TOKEN_QUERY};
    use windows_sys::Win32::Storage::FileSystem::{READ_CONTROL, WRITE_DAC};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION};

    struct Local(*mut core::ffi::c_void);
    impl Drop for Local {
        fn drop(&mut self) {
            unsafe { LocalFree(self.0.cast()) };
        }
    }
    fn grant(object: HANDLE, sids: &[Local], rights: u32) -> std::io::Result<()> {
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut descriptor: *mut core::ffi::c_void = std::ptr::null_mut();
        let status = unsafe {
            GetSecurityInfo(object, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, std::ptr::null_mut(), std::ptr::null_mut(), &mut dacl, std::ptr::null_mut(), &mut descriptor)
        };
        let descriptor = Local(descriptor);
        if status != 0 {
            return Err(std::io::Error::from_raw_os_error(status as i32));
        }
        let entries: Vec<EXPLICIT_ACCESS_W> = sids
            .iter()
            .map(|sid| EXPLICIT_ACCESS_W {
                grfAccessPermissions: rights,
                grfAccessMode: GRANT_ACCESS,
                grfInheritance: NO_INHERITANCE,
                Trustee: TRUSTEE_W {
                    pMultipleTrustee: std::ptr::null_mut(),
                    MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                    TrusteeForm: TRUSTEE_IS_SID,
                    TrusteeType: TRUSTEE_IS_UNKNOWN,
                    ptstrName: sid.0.cast(),
                },
            })
            .collect();
        let mut merged: *mut ACL = std::ptr::null_mut();
        let status = unsafe { SetEntriesInAclW(entries.len() as u32, entries.as_ptr(), dacl, &mut merged) };
        let merged = Local(merged.cast());
        if status != 0 {
            return Err(std::io::Error::from_raw_os_error(status as i32));
        }
        let status = unsafe {
            SetSecurityInfo(object, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, std::ptr::null_mut(), std::ptr::null_mut(), merged.0.cast(), std::ptr::null())
        };
        drop(descriptor);
        if status != 0 {
            return Err(std::io::Error::from_raw_os_error(status as i32));
        }
        Ok(())
    }

    let mut converted = Vec::with_capacity(sids.len());
    for sid in sids {
        let text = wide(sid);
        let mut raw: *mut core::ffi::c_void = std::ptr::null_mut();
        if unsafe { ConvertStringSidToSidW(text.as_ptr(), &mut raw) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        converted.push(Local(raw));
    }
    if converted.is_empty() {
        return Ok(());
    }
    grant(unsafe { GetCurrentProcess() }, &converted, PROCESS_QUERY_LIMITED_INFORMATION)?;
    let mut token: HANDLE = std::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), READ_CONTROL | WRITE_DAC, &mut token) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let token = Owned(token);
    grant(token.0, &converted, TOKEN_QUERY)
}

pub unsafe fn impersonated_client_sid(pipe: HANDLE) -> std::io::Result<String> {
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, RevertToSelf, TOKEN_QUERY, TOKEN_USER, TokenUser};
    use windows_sys::Win32::System::Pipes::ImpersonateNamedPipeClient;
    use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

    if unsafe { ImpersonateNamedPipeClient(pipe) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut token: HANDLE = std::ptr::null_mut();
    let opened = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) };
    let error = std::io::Error::last_os_error();
    if unsafe { RevertToSelf() } == 0 {
        std::process::abort();
    }
    if opened == 0 {
        return Err(error);
    }
    let token = Owned(token);
    let mut len = 0u32;
    unsafe { GetTokenInformation(token.0, TokenUser, std::ptr::null_mut(), 0, &mut len) };
    let mut buffer = vec![0usize; (len as usize).div_ceil(std::mem::size_of::<usize>()).max(1)];
    if unsafe { GetTokenInformation(token.0, TokenUser, buffer.as_mut_ptr().cast(), len, &mut len) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let user = unsafe { &*(buffer.as_ptr() as *const TOKEN_USER) };
    let mut text: *mut u16 = std::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut text) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let sid = unsafe {
        let len = (0..).take_while(|&i| *text.add(i) != 0).count();
        String::from_utf16_lossy(std::slice::from_raw_parts(text, len))
    };
    unsafe { LocalFree(text.cast()) };
    Ok(sid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_server_reads_its_clients_sid_by_impersonation_before_any_data() {
        let user = crate::peer::current_user_sid().unwrap();
        let name = format!(r"\\.\pipe\custody-wire-impersonate-{}", std::process::id());
        let listener = NamedPipeListener::new(&name, &user);
        let server = listener.create().unwrap();
        let client = std::thread::spawn(move || NamedPipeConnector::new(&name).connect().map(|c| c.stream));
        let handle = server.as_raw_handle() as HANDLE;
        match overlapped(handle, None, |op| unsafe { ConnectNamedPipe(handle, op) }) {
            Ok(_) => {}
            Err(error) if error.raw_os_error() == Some(ERROR_PIPE_CONNECTED as i32) => {}
            Err(error) => panic!("connect: {error}"),
        }
        let _stream = client.join().unwrap().unwrap();
        assert_eq!(unsafe { impersonated_client_sid(handle) }.unwrap(), user);
    }

    #[test]
    fn a_read_begun_after_a_shutdown_returns() {
        let user = crate::peer::current_user_sid().unwrap();
        let name = format!(r"\\.\pipe\custody-wire-shutdown-{}", std::process::id());
        let listener = NamedPipeListener::new(&name, &user);
        let server = std::thread::spawn(move || listener.accept().unwrap());
        let client = loop {
            match NamedPipeConnector::new(&name).connect() {
                Ok(connection) => break connection.stream,
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(5)),
            }
        };
        let _server = server.join().unwrap();
        let mut reader = client.try_clone_duplex().unwrap();
        client.shutdown_both();
        let (done, waited) = std::sync::mpsc::channel();
        std::thread::spawn(move || done.send(reader.read(&mut [0u8; 1]).is_err()));
        assert_eq!(waited.recv_timeout(std::time::Duration::from_secs(5)), Ok(true), "the read never returned");
    }
}

pub struct NamedPipeConnector {
    name: Vec<u16>,
}

impl NamedPipeConnector {
    pub fn new(name: &str) -> Self {
        Self { name: wide(name) }
    }
}

impl Connector for NamedPipeConnector {
    fn connect(&self) -> std::io::Result<Connection> {
        for _ in 0..50 {
            let handle = unsafe {
                CreateFileW(self.name.as_ptr(), GENERIC_READ | GENERIC_WRITE, 0, std::ptr::null(), OPEN_EXISTING, FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, std::ptr::null_mut())
            };
            if handle == INVALID_HANDLE_VALUE {
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) {
                    unsafe { WaitNamedPipeW(self.name.as_ptr(), 100) };
                    continue;
                }
                return Err(error);
            }
            let file = unsafe { File::from_raw_handle(handle as RawHandle) };
            let peer = peer_facts::pipe_server_peer(handle)?;
            return Ok(Connection {
                stream: Box::new(PipeStream { file, server: false, closed: Arc::default() }),
                peer,
                process: Default::default(),
            });
        }
        Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "the custodian pipe stayed busy"))
    }
}
