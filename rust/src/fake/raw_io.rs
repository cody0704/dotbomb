use std::io;
use std::time::Duration;

/// Platform-abstracted L2 raw frame transceiver used by ARP and NDP resolution.
/// - Linux: pure-Rust `AF_PACKET` `SOCK_RAW` bound to `if_name` + `eth_proto` (zero libpcap).
/// - macOS / Windows / other: `pcap` (`libpcap` on macOS, Npcap on Windows).
pub struct RawL2Socket {
    #[cfg(target_os = "linux")]
    inner: linux::LinuxRawL2,
    #[cfg(not(target_os = "linux"))]
    inner: pcap_io::PcapRawL2,
}

impl RawL2Socket {
    pub fn open(if_name: &str, eth_proto: u16, read_timeout: Duration) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            Ok(Self {
                inner: linux::LinuxRawL2::open(if_name, eth_proto, read_timeout)?,
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(Self {
                inner: pcap_io::PcapRawL2::open(if_name, eth_proto, read_timeout)?,
            })
        }
    }

    pub fn send_frame(&mut self, frame: &[u8]) -> io::Result<()> {
        self.inner.send_frame(frame)
    }

    /// Reads the next raw Ethernet frame, returning `Ok(None)` on read timeout.
    pub fn recv_frame(&mut self) -> io::Result<Option<Vec<u8>>> {
        self.inner.recv_frame()
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::CString;
    use std::io;
    use std::mem::{size_of, zeroed};
    use std::time::Duration;

    pub struct LinuxRawL2 {
        fd: libc::c_int,
        sll: libc::sockaddr_ll,
        timeout_ms: libc::c_int,
        buf: Vec<u8>,
    }

    impl LinuxRawL2 {
        pub fn open(if_name: &str, eth_proto: u16, read_timeout: Duration) -> io::Result<Self> {
            let cname = CString::new(if_name)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad if_name"))?;
            let ifindex = unsafe { libc::if_nametoindex(cname.as_ptr()) };
            if ifindex == 0 {
                return Err(io::Error::last_os_error());
            }

            let proto_be = eth_proto.to_be();
            let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, i32::from(proto_be)) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }

            let mut sll: libc::sockaddr_ll = unsafe { zeroed() };
            sll.sll_family = libc::AF_PACKET as u16;
            sll.sll_protocol = proto_be;
            sll.sll_ifindex = ifindex as i32;

            if unsafe {
                libc::bind(
                    fd,
                    &sll as *const _ as *const libc::sockaddr,
                    size_of::<libc::sockaddr_ll>() as libc::socklen_t,
                )
            } < 0
            {
                let err = io::Error::last_os_error();
                unsafe {
                    libc::close(fd);
                }
                return Err(err);
            }

            Ok(Self {
                fd,
                sll,
                timeout_ms: read_timeout.as_millis().clamp(1, i32::MAX as u128) as libc::c_int,
                buf: vec![0u8; 65536],
            })
        }

        pub fn send_frame(&mut self, frame: &[u8]) -> io::Result<()> {
            let n = unsafe {
                libc::sendto(
                    self.fd,
                    frame.as_ptr() as *const libc::c_void,
                    frame.len(),
                    0,
                    &self.sll as *const _ as *const libc::sockaddr,
                    size_of::<libc::sockaddr_ll>() as libc::socklen_t,
                )
            };
            if n < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        }

        pub fn recv_frame(&mut self) -> io::Result<Option<Vec<u8>>> {
            let mut pfd = libc::pollfd {
                fd: self.fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let pr = unsafe { libc::poll(&mut pfd, 1, self.timeout_ms) };
            if pr == 0 {
                return Ok(None);
            }
            if pr < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    return Ok(None);
                }
                return Err(err);
            }
            let n = unsafe {
                libc::recv(
                    self.fd,
                    self.buf.as_mut_ptr() as *mut libc::c_void,
                    self.buf.len(),
                    0,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock || err.kind() == io::ErrorKind::TimedOut
                {
                    return Ok(None);
                }
                return Err(err);
            }
            Ok(Some(self.buf[..n as usize].to_vec()))
        }
    }

    impl Drop for LinuxRawL2 {
        fn drop(&mut self) {
            if self.fd >= 0 {
                unsafe {
                    libc::close(self.fd);
                }
                self.fd = -1;
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod pcap_io {
    use std::io;
    use std::time::Duration;

    use pcap::{Active, Capture};

    use crate::fake::frame::{ETH_TYPE_ARP, ETH_TYPE_IPV6};

    pub struct PcapRawL2 {
        cap: Capture<Active>,
    }

    impl PcapRawL2 {
        pub fn open(if_name: &str, eth_proto: u16, read_timeout: Duration) -> io::Result<Self> {
            let timeout_ms = read_timeout.as_millis().clamp(1, i32::MAX as u128) as i32;
            let mut cap = Capture::from_device(if_name)
                .map_err(|e| io::Error::other(format!("pcap device {if_name}: {e}")))?
                .promisc(true)
                .snaplen(65535)
                .timeout(timeout_ms)
                .immediate_mode(true)
                .open()
                .map_err(|e| io::Error::other(format!("pcap open {if_name}: {e}")))?;

            // Best-effort kernel BPF filter matching Go's arp.go / ndp.go.
            let filter = match eth_proto {
                ETH_TYPE_ARP => Some("arp"),
                ETH_TYPE_IPV6 => Some("icmp6"),
                _ => None,
            };
            if let Some(expr) = filter {
                let _ = cap.filter(expr, true);
            }

            Ok(Self { cap })
        }

        pub fn send_frame(&mut self, frame: &[u8]) -> io::Result<()> {
            self.cap
                .sendpacket(frame)
                .map_err(|e| io::Error::other(e.to_string()))
        }

        pub fn recv_frame(&mut self) -> io::Result<Option<Vec<u8>>> {
            match self.cap.next_packet() {
                Ok(pkt) => Ok(Some(pkt.data.to_vec())),
                Err(pcap::Error::TimeoutExpired) => Ok(None),
                Err(e) => Err(io::Error::other(e.to_string())),
            }
        }
    }
}
