//! Asynchronous TUN device creation and packet I/O.
//!
//! Only Linux is fully supported at runtime. On other platforms the constructors
//! return an `Unsupported` error so the workspace still builds (for example on a
//! macOS development machine) without pulling in platform-specific TUN shims.

#[cfg(target_os = "linux")]
mod imp {
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

    use tokio::io::unix::AsyncFd;

    /// ioctl request used to create or attach to a TUN interface.
    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;

    /// An async, non-blocking Layer-3 tunnel interface.
    pub struct AsyncTun {
        fd: AsyncFd<OwnedFd>,
        name: String,
    }

    impl AsyncTun {
        /// Opens `/dev/net/tun` and attaches a TUN interface called `name`.
        #[allow(deprecated)] // AsyncFd::new is deprecated but still the neatest fit here.
        pub fn create(name: &str, _mtu: u16) -> io::Result<Self> {
            let path = std::ffi::CString::new("/dev/net/tun").unwrap();
            // SAFETY: the path pointer is valid for the duration of the call.
            let raw = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: we own the freshly opened descriptor.
            let owned = unsafe { OwnedFd::from_raw_fd(raw) };

            // SAFETY: ifreq is a plain-old-data C struct and zeroing is valid.
            let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
            for (dst, src) in ifr
                .ifr_name
                .iter_mut()
                .zip(name.bytes().take(libc::IFNAMSIZ - 1))
            {
                *dst = src as libc::c_char;
            }
            // Writing the flags through the ifreq union is safe for setup ioctls.
            ifr.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;

            // SAFETY: the descriptor and ifreq pointer are valid.
            // The `ioctl` request type differs between libc targets (c_ulong on
            // gnu, i32 on musl), so cast the constant to the inferred width.
            let rc = unsafe { libc::ioctl(owned.as_raw_fd(), TUNSETIFF as _, &mut ifr) };
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }

            set_nonblocking(owned.as_raw_fd())?;
            let fd = AsyncFd::new(owned)?;
            Ok(Self {
                fd,
                name: name.to_string(),
            })
        }

        /// Returns the interface name.
        pub fn name(&self) -> &str {
            &self.name
        }

        /// Returns the raw file descriptor, useful for `setsockopt` style tuning.
        pub fn raw_fd(&self) -> RawFd {
            self.fd.as_raw_fd()
        }

        /// Reads a single IP packet into `buf`, returning its length.
        pub async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
            loop {
                let mut guard = self.fd.readable().await?;
                match guard.try_io(|inner| read_fd(inner.as_raw_fd(), buf)) {
                    Ok(result) => return result,
                    Err(_would_block) => continue,
                }
            }
        }

        /// Writes a single IP packet from `buf`, returning bytes written.
        pub async fn send(&self, buf: &[u8]) -> io::Result<usize> {
            loop {
                let mut guard = self.fd.writable().await?;
                match guard.try_io(|inner| write_fd(inner.as_raw_fd(), buf)) {
                    Ok(result) => return result,
                    Err(_would_block) => continue,
                }
            }
        }
    }

    fn set_nonblocking(fd: RawFd) -> io::Result<()> {
        // SAFETY: fcntl with F_GETFL/F_SETFL is safe on a valid descriptor.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: as above.
        let rc = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn read_fd(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
        // SAFETY: buf is a valid writable slice of the given length.
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }

    fn write_fd(fd: RawFd, buf: &[u8]) -> io::Result<usize> {
        // SAFETY: buf is a valid readable slice of the given length.
        let n = unsafe { libc::write(fd, buf.as_ptr() as *const libc::c_void, buf.len()) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use std::io;

    /// Placeholder for platforms without a TUN implementation.
    pub struct AsyncTun {
        name: String,
    }

    impl AsyncTun {
        /// TUN creation is only available on Linux builds.
        pub fn create(_name: &str, _mtu: u16) -> io::Result<Self> {
            Err(unsupported())
        }

        /// Returns the interface name.
        pub fn name(&self) -> &str {
            &self.name
        }

        /// Returns a placeholder file descriptor.
        pub fn raw_fd(&self) -> i32 {
            -1
        }

        /// Always fails on unsupported platforms.
        pub async fn recv(&self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(unsupported())
        }

        /// Always fails on unsupported platforms.
        pub async fn send(&self, _buf: &[u8]) -> io::Result<usize> {
            Err(unsupported())
        }
    }

    fn unsupported() -> io::Error {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "TUN interfaces are only supported on Linux builds",
        )
    }
}

pub use imp::AsyncTun;
