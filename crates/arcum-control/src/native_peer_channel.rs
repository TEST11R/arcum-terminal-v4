//! Connector-side transport building block for separately provisioned Linux
//! lab processes. It cannot grant operations or choose a destination from UI input.
use crate::native_delivery::DeliveryError;
use rustix::{
    fs::{fcntl_getfl, fcntl_setfl, OFlags},
    net::{connect, socket_with, sockopt, AddressFamily, SocketAddrUnix, SocketFlags, SocketType},
};
use std::{
    fs,
    io::{self, Read, Write},
    num::NonZeroU32,
    os::unix::{
        fs::{FileTypeExt, MetadataExt},
        net::UnixStream,
    },
    path::PathBuf,
    time::{Duration, Instant},
};

pub(crate) const MAX_PINNED_ROUTES: usize = 1024;

/// Trusted deployment input. A connector route never accepts a URL or a socket
/// path supplied by the authenticated Bridge account. Signed dispatch and
/// receipt checks remain mandatory after transport authentication.
#[derive(Clone)]
pub struct UnixPeerRoute {
    socket: PathBuf,
    peer_uid: u32,
    timeout: Duration,
}

impl UnixPeerRoute {
    pub fn new(socket: PathBuf, peer_uid: u32, timeout: Duration) -> Result<Self, DeliveryError> {
        if !socket.is_absolute()
            || socket.file_name().is_none()
            || peer_uid == 0
            || peer_uid == u32::MAX
            || timeout.is_zero()
            || timeout > Duration::from_secs(10)
        {
            return Err(DeliveryError::Transport);
        }
        SocketAddrUnix::new(&socket).map_err(|_| DeliveryError::Transport)?;
        Ok(Self {
            socket,
            peer_uid,
            timeout,
        })
    }

    /// Reject substituted or publicly writable paths and authenticate the local
    /// process before exchanging bytes. A full listener queue fails closed.
    pub fn open(&self) -> Result<UnixStream, DeliveryError> {
        self.open_pinned(None)
    }

    pub(crate) fn open_pinned(&self, expected_pid: Option<NonZeroU32>) -> Result<UnixStream, DeliveryError> {
        let parent = self.socket.parent().ok_or(DeliveryError::Transport)?;
        if fs::canonicalize(parent).map_err(|_| DeliveryError::Transport)? != parent {
            return Err(DeliveryError::Transport);
        }
        let dir = fs::symlink_metadata(parent).map_err(|_| DeliveryError::Transport)?;
        let socket = fs::symlink_metadata(&self.socket).map_err(|_| DeliveryError::Transport)?;
        if !dir.is_dir()
            || dir.mode() & 0o022 != 0
            || (dir.uid() != 0 && dir.uid() != self.peer_uid)
            || !socket.file_type().is_socket()
            || socket.uid() != self.peer_uid
            || socket.mode() & 0o006 != 0
        {
            return Err(DeliveryError::Transport);
        }
        let addr = SocketAddrUnix::new(&self.socket).map_err(|_| DeliveryError::Transport)?;
        let fd = socket_with(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .map_err(|_| DeliveryError::Transport)?;
        // Local Unix connect either establishes immediately or fails. No
        // connection loop, alternate endpoint, or retry after signed dispatch.
        connect(&fd, &addr).map_err(|_| DeliveryError::Transport)?;
        let peer = sockopt::socket_peercred(&fd).map_err(|_| DeliveryError::Transport)?;
        if peer.uid.as_raw() != self.peer_uid
            || expected_pid
                .is_some_and(|pid| u32::try_from(peer.pid.as_raw_pid()).ok() != Some(pid.get()))
        {
            return Err(DeliveryError::Transport);
        }
        let flags = fcntl_getfl(&fd).map_err(|_| DeliveryError::Transport)?;
        fcntl_setfl(&fd, flags - OFlags::NONBLOCK).map_err(|_| DeliveryError::Transport)?;
        let stream = UnixStream::from(fd);
        stream
            .set_read_timeout(Some(self.timeout))
            .map_err(|_| DeliveryError::Transport)?;
        stream
            .set_write_timeout(Some(self.timeout))
            .map_err(|_| DeliveryError::Transport)?;
        Ok(stream)
    }

    /// Build a one-exchange stream without starting the worker's socket timeout.
    /// Kernel credentials are checked exactly once, on the first nonempty write.
    pub fn deferred(&self, expected_pid: Option<NonZeroU32>) -> DeferredUnixPeerStream {
        DeferredUnixPeerStream {
            route: Some(self.clone()),
            expected_pid,
            connected: None,
            deadline: None,
        }
    }
}

pub struct DeferredUnixPeerStream {
    route: Option<UnixPeerRoute>,
    expected_pid: Option<NonZeroU32>,
    connected: Option<UnixStream>,
    deadline: Option<Instant>,
}
impl DeferredUnixPeerStream {
    // The entire deferred exchange shares one monotonic deadline. Progress
    // in tiny fragments cannot keep a claimed dispatch open indefinitely.
    fn exchange_io<T>(
        &mut self,
        operation: impl FnOnce(&mut UnixStream) -> io::Result<T>,
    ) -> io::Result<T> {
        let deadline = self.deadline.ok_or(io::ErrorKind::NotConnected)?;
        let result = (|| {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or(io::ErrorKind::TimedOut)?;
            let stream = self.connected.as_mut().ok_or(io::ErrorKind::NotConnected)?;
            stream.set_read_timeout(Some(remaining))?;
            stream.set_write_timeout(Some(remaining))?;
            let value = operation(stream)?;
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            Ok(value)
        })();
        // No reconnect or replay after uncertain transport failure. EINTR
        // may be retried by read_exact/write_all within the same deadline.
        if result
            .as_ref()
            .is_err_and(|e: &io::Error| e.kind() != io::ErrorKind::Interrupted)
        {
            self.connected.take();
        }
        result
    }
}
impl Write for DeferredUnixPeerStream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        if self.connected.is_none() {
            let route = self.route.take().ok_or(io::ErrorKind::NotConnected)?;
            self.deadline = Some(Instant::now() + route.timeout);
            self.connected = Some(
                route
                    .open_pinned(self.expected_pid)
                    .map_err(|_| io::ErrorKind::PermissionDenied)?,
            );
        }
        self.exchange_io(|stream| stream.write(bytes))
    }
    fn flush(&mut self) -> io::Result<()> {
        self.exchange_io(|stream| stream.flush())
    }
}
impl Read for DeferredUnixPeerStream {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.exchange_io(|stream| stream.read(bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        os::unix::{
            fs::{DirBuilderExt, PermissionsExt},
            net::UnixListener,
        },
    };

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!("arcum-peer-{}", uuid::Uuid::new_v4()));
            fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn expired_exchange_discards_socket_and_cannot_reopen() {
        let (stream, mut peer) = UnixStream::pair().unwrap();
        let mut exchange = DeferredUnixPeerStream {
            route: None,
            expected_pid: None,
            connected: Some(stream),
            deadline: Some(Instant::now()),
        };
        assert_eq!(
            exchange.read(&mut [0]).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert!(exchange.connected.is_none());
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
        assert_eq!(
            exchange.write(b"no retry").unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
    }

    #[test]
    fn reject_untrusted_route_values() {
        assert!(UnixPeerRoute::new(PathBuf::from("socket"), 1000, Duration::from_secs(1)).is_err());
        assert!(
            UnixPeerRoute::new(PathBuf::from("/tmp/socket"), 0, Duration::from_secs(1)).is_err()
        );
        assert!(
            UnixPeerRoute::new(PathBuf::from("/tmp/socket"), 1000, Duration::from_secs(11))
                .is_err()
        );
    }

    #[test]
    fn reject_wrong_owner_before_exchange() {
        let f = Fixture::new();
        let p = f.0.join("worker.sock");
        let _socket = UnixListener::bind(&p).unwrap();
        let wrong = if rustix::process::geteuid().as_raw() == 65_534 {
            65_533
        } else {
            65_534
        };
        let route = UnixPeerRoute::new(p, wrong, Duration::from_secs(1)).unwrap();
        assert!(route.open().is_err());
    }

    #[test]
    #[ignore = "run this real socket test as the non-root connector account"]
    fn same_uid_wrong_pid_receives_no_bytes_and_cannot_retry() {
        let f = Fixture::new();
        let p = f.0.join("worker.sock");
        let listener = UnixListener::bind(&p).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o660)).unwrap();
        let uid = rustix::process::geteuid().as_raw();
        let route = UnixPeerRoute::new(p, uid, Duration::from_secs(1)).unwrap();
        let actual_pid = std::process::id();
        let wrong_pid = NonZeroU32::new(if actual_pid == 1 { 2 } else { 1 }).unwrap();
        let mut bridge = route.deferred(Some(wrong_pid));
        assert_eq!(
            bridge.write(b"must not be delivered").unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        let (mut peer, _) = listener.accept().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
        assert_eq!(
            bridge.write(b"no retry").unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        listener.set_nonblocking(true).unwrap();
        assert!(matches!(listener.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
    }

    #[test]
    #[ignore = "run this real socket test as the non-root connector account"]
    fn exchanges_only_with_the_configured_non_root_peer() {
        let f = Fixture::new();
        let p = f.0.join("worker.sock");
        let listener = UnixListener::bind(&p).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o660)).unwrap();
        let uid = rustix::process::geteuid().as_raw();
        let route = UnixPeerRoute::new(p, uid, Duration::from_secs(1)).unwrap();
        let mut bridge = route.deferred(NonZeroU32::new(std::process::id()));
        listener.set_nonblocking(true).unwrap();
        assert!(matches!(listener.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
        assert_eq!(
            bridge.read(&mut [0]).unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        assert!(matches!(listener.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
        bridge.write_all(b"ready").unwrap();
        let (mut worker, _) = listener.accept().unwrap();
        let mut msg = [0; 5];
        worker.read_exact(&mut msg).unwrap();
        assert_eq!(&msg, b"ready");
        worker.write_all(b"valid").unwrap();
        bridge.read_exact(&mut msg).unwrap();
        assert_eq!(&msg, b"valid");
    }
}
