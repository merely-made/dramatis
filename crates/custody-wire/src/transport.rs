// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! The transport trait the contract runs over, and its two OS transports:
//! a Unix-domain socket (0600, owned by the vault owner) and a Windows named pipe whose DACL admits only
//! the vault owner and whose peers are checked by token SID. Each accepted
//! or connected stream carries its OS-established [`Peer`]. Blocking I/O
//! with a watchdog that shuts the stream down replaces read timeouts, so
//! one deadline mechanism serves both platforms.

use std::io::{Read, Write};

use crate::peer::Peer;

/// One full-duplex local stream.
pub trait Duplex: Read + Write + Send + Sync {
    /// A second handle on the same stream, for a reader thread.
    fn try_clone_duplex(&self) -> std::io::Result<Box<dyn Duplex>>;
    /// End both directions now; a blocked read on any handle returns.
    fn shutdown_both(&self);
}

/// The process behind an accepted socket, as a handle the kernel made at
/// connect time (Linux `SO_PEERPIDFD`). Unlike a pid it cannot be reused by
/// another process. Empty where the OS gives none.
#[derive(Clone, Debug, Default)]
pub struct PeerProcess {
    #[cfg(unix)]
    fd: Option<std::sync::Arc<std::os::fd::OwnedFd>>,
}

#[cfg(unix)]
impl PeerProcess {
    /// The handle, if the socket's peer had one.
    #[must_use]
    pub fn fd(&self) -> Option<std::os::fd::BorrowedFd<'_>> {
        use std::os::fd::AsFd;
        self.fd.as_ref().map(|fd| fd.as_fd())
    }

    /// Ask the kernel for the peer's process handle (Linux 6.5 and later).
    #[cfg(target_os = "linux")]
    fn of(stream: &std::os::unix::net::UnixStream) -> Self {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        let mut fd: libc::c_int = -1;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: an int-sized out parameter for SO_PEERPIDFD on a live socket.
        let rc = unsafe {
            libc::getsockopt(stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERPIDFD, (&raw mut fd).cast(), &raw mut len)
        };
        // SAFETY: on success the kernel returned a new descriptor we now own.
        let fd = (rc == 0 && fd >= 0).then(|| std::sync::Arc::new(unsafe { OwnedFd::from_raw_fd(fd) }));
        Self { fd }
    }

    #[cfg(not(target_os = "linux"))]
    fn of(_: &std::os::unix::net::UnixStream) -> Self {
        Self::default()
    }
}

/// An accepted or connected stream and who is on the other end.
pub struct Connection {
    pub stream: Box<dyn Duplex>,
    pub peer: Peer,
    /// The peer's process handle, taken at accept (server side only).
    pub process: PeerProcess,
}

/// The server side: accept one connection at a time.
pub trait Listener: Send {
    fn accept(&self) -> std::io::Result<Connection>;
}

/// The client side: connect, reporting the server's OS identity.
pub trait Connector: Send + Sync {
    fn connect(&self) -> std::io::Result<Connection>;
}

#[cfg(unix)]
pub use unix::{UnixSocketConnector, UnixSocketListener};

#[cfg(unix)]
mod unix {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};

    use super::{Connection, Connector, Duplex, Listener};
    use crate::peer::{effective_uid, unix_peer};

    impl Duplex for UnixStream {
        fn try_clone_duplex(&self) -> std::io::Result<Box<dyn Duplex>> {
            Ok(Box::new(self.try_clone()?))
        }

        fn shutdown_both(&self) {
            let _ = self.shutdown(std::net::Shutdown::Both);
        }
    }

    /// A Unix-domain listener at an owner-only path.
    pub struct UnixSocketListener {
        listener: UnixListener,
        path: Option<PathBuf>,
        signed: Vec<crate::peer::SignedIdentity>,
    }

    impl UnixSocketListener {
        /// Bind `path` at 0600. A stale socket owned by this user with no
        /// listener is replaced; anything else at the path is refused, so a
        /// second custodian fails loudly instead of orphaning the first.
        pub fn bind(path: &Path) -> std::io::Result<Self> {
            if let Some(parent) = path.parent() {
                let meta = std::fs::metadata(parent)?;
                if meta.uid() != effective_uid() || meta.mode() & 0o022 != 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "the socket directory must be owned by the custodian and not group- or world-writable",
                    ));
                }
            }
            match std::fs::symlink_metadata(path) {
                Ok(meta) => {
                    if !meta.file_type().is_socket() || meta.uid() != effective_uid() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::AlreadyExists,
                            "the endpoint path holds something other than this user's socket",
                        ));
                    }
                    match UnixStream::connect(path) {
                        Ok(_) => {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::AddrInUse,
                                "another custodian serves this endpoint",
                            ));
                        },
                        Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                            std::fs::remove_file(path)?;
                        },
                        Err(error) => return Err(error),
                    }
                },
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {},
                Err(error) => return Err(error),
            }
            // Bind under a 0177 umask so the socket is never visible at a looser mode.
            // SAFETY: umask only swaps the process mask; the previous one is restored.
            let before = unsafe { libc::umask(0o177) };
            let bound = UnixListener::bind(path);
            unsafe { libc::umask(before) };
            let listener = bound?;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
            Ok(Self {
                listener,
                path: Some(path.to_path_buf()),
                signed: Vec::new(),
            })
        }

        /// On macOS, report a peer satisfying one of these signing
        /// requirements as that signed identity rather than its uid.
        pub fn with_signed(mut self, signed: Vec<crate::peer::SignedIdentity>) -> Self {
            self.signed = signed;
            self
        }

        /// Wrap an already-bound listener (tests).
        pub fn from_listener(listener: UnixListener) -> Self {
            Self {
                listener,
                path: None,
                signed: Vec::new(),
            }
        }
    }

    impl Drop for UnixSocketListener {
        fn drop(&mut self) {
            if let Some(path) = &self.path {
                let _ = std::fs::remove_file(path);
            }
        }
    }

    impl Listener for UnixSocketListener {
        fn accept(&self) -> std::io::Result<Connection> {
            loop {
                let (stream, _) = self.listener.accept()?;
                // A client that cannot be identified is dropped, not the listener.
                match identify(stream.as_raw_fd(), &self.signed) {
                    Ok(peer) => {
                        let process = super::PeerProcess::of(&stream);
                        return Ok(Connection {
                            stream: Box::new(stream),
                            peer,
                            process,
                        });
                    }
                    Err(error) => eprintln!("djinn-custodian: refused an unidentified socket client: {error}"),
                }
            }
        }
    }

    fn identify(fd: std::os::fd::RawFd, signed: &[crate::peer::SignedIdentity]) -> std::io::Result<crate::peer::Peer> {
        #[cfg(target_os = "macos")]
        if let Some(peer) = crate::peer::signed_peer(fd, signed) {
            return Ok(peer);
        }
        let _ = signed;
        unix_peer(fd)
    }

    /// Connect to a custodian's Unix-domain socket.
    pub struct UnixSocketConnector {
        path: PathBuf,
        signed: Vec<crate::peer::SignedIdentity>,
    }

    impl UnixSocketConnector {
        pub fn new(path: impl Into<PathBuf>) -> Self {
            Self {
                path: path.into(),
                signed: Vec::new(),
            }
        }

        /// On macOS, identify a server satisfying one of these signing
        /// requirements by that identity.
        pub fn with_signed(mut self, signed: Vec<crate::peer::SignedIdentity>) -> Self {
            self.signed = signed;
            self
        }
    }

    impl Connector for UnixSocketConnector {
        fn connect(&self) -> std::io::Result<Connection> {
            let stream = UnixStream::connect(&self.path)?;
            let peer = identify(stream.as_raw_fd(), &self.signed)?;
            Ok(Connection {
                stream: Box::new(stream),
                peer,
                process: super::PeerProcess::default(),
            })
        }
    }
}

#[cfg(windows)]
pub use windows::{NamedPipeConnector, NamedPipeListener, admit_identification, impersonated_client_sid};

#[cfg(windows)]
pub(crate) mod windows;
