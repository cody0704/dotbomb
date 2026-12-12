use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Network interface metadata resolved natively:
/// - Linux / macOS / Unix: `getifaddrs` via `libc`
/// - Windows: `GetAdaptersAddresses` (`iphlpapi.dll`), supporting both friendly
///   names (e.g. `"Ethernet"`) and Npcap `\Device\NPF_{GUID}` paths.
#[derive(Debug, Clone)]
pub struct InterfaceInfo {
    pub name: String,
    /// Device name passed to `pcap` / raw L2 sockets (`\Device\NPF_{GUID}` on Windows,
    /// interface name on Unix).
    pub pcap_name: String,
    pub mac: Option<[u8; 6]>,
    pub ipv4_nets: Vec<(Ipv4Addr, Ipv4Addr)>, // (addr, mask)
    pub ipv6_nets: Vec<(Ipv6Addr, Ipv6Addr)>, // (addr, mask)
    pub default_gateway_v4: Option<Ipv4Addr>,
    pub default_gateway_v6: Option<Ipv6Addr>,
}

impl InterfaceInfo {
    pub fn first_ipv4(&self) -> Ipv4Addr {
        self.ipv4_nets
            .first()
            .map(|(ip, _)| *ip)
            .unwrap_or(Ipv4Addr::UNSPECIFIED)
    }

    pub fn on_link_v4(&self, target: Ipv4Addr) -> bool {
        let t = u32::from(target);
        self.ipv4_nets.iter().any(|(ip, mask)| {
            let m = u32::from(*mask);
            m != 0 && (u32::from(*ip) & m) == (t & m)
        })
    }

    pub fn on_link_v6(&self, target: Ipv6Addr) -> bool {
        let t = u128::from(target);
        self.ipv6_nets.iter().any(|(ip, mask)| {
            let m = u128::from(*mask);
            m != 0 && (u128::from(*ip) & m) == (t & m)
        })
    }

    /// Returns the interface's IPv6 link-local unicast address (`fe80::/10`),
    /// falling back to any global IPv6 address on the interface.
    pub fn link_local_ipv6(&self) -> Option<Ipv6Addr> {
        let mut fallback = None;
        for (ip, _) in &self.ipv6_nets {
            let seg0 = ip.segments()[0];
            if (seg0 & 0xffc0) == 0xfe80 {
                return Some(*ip);
            }
            if fallback.is_none() {
                fallback = Some(*ip);
            }
        }
        fallback
    }
}

/// Resolves a user-supplied `-finet` name to the device name `pcap` expects.
/// On Unix this is unchanged; on Windows a friendly name like `"Ethernet"` is
/// mapped to `\Device\NPF_{GUID}`.
#[cfg(not(target_os = "linux"))]
pub fn pcap_device_name(if_name: &str) -> String {
    #[cfg(target_os = "windows")]
    {
        if if_name.to_ascii_lowercase().starts_with(r"\device\npf_") {
            return if_name.to_string();
        }
        if let Ok(info) = lookup_interface(if_name) {
            return info.pcap_name;
        }
    }
    if_name.to_string()
}

pub fn prefix_len_to_ipv4_mask(prefix_len: u8) -> Ipv4Addr {
    if prefix_len == 0 {
        Ipv4Addr::from(0u32)
    } else if prefix_len >= 32 {
        Ipv4Addr::from(u32::MAX)
    } else {
        Ipv4Addr::from(!0u32 << (32 - prefix_len))
    }
}

pub fn prefix_len_to_ipv6_mask(prefix_len: u8) -> Ipv6Addr {
    if prefix_len == 0 {
        Ipv6Addr::from(0u128)
    } else if prefix_len >= 128 {
        Ipv6Addr::from(u128::MAX)
    } else {
        Ipv6Addr::from(!0u128 << (128 - prefix_len))
    }
}

pub fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

pub fn parse_mac(s: &str) -> Result<[u8; 6], String> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        return Err(format!("invalid MAC address {s:?}"));
    }
    let mut mac = [0u8; 6];
    for (i, part) in parts.iter().enumerate() {
        mac[i] = u8::from_str_radix(part, 16).map_err(|_| format!("invalid MAC octet {part:?}"))?;
    }
    Ok(mac)
}

#[derive(Debug)]
pub struct NetIfError(pub String);

impl fmt::Display for NetIfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for NetIfError {}

#[cfg(unix)]
pub fn lookup_interface(if_name: &str) -> Result<InterfaceInfo, String> {
    use std::ffi::CStr;
    use std::ptr;

    let mut head: *mut libc::ifaddrs = ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(format!("getifaddrs: {}", std::io::Error::last_os_error()));
    }

    let mut found = false;
    let mut info = InterfaceInfo {
        name: if_name.to_string(),
        pcap_name: if_name.to_string(),
        mac: None,
        ipv4_nets: Vec::new(),
        ipv6_nets: Vec::new(),
        default_gateway_v4: None,
        default_gateway_v6: None,
    };

    let mut cur = head;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;

        if ifa.ifa_name.is_null() {
            continue;
        }
        let name = unsafe { CStr::from_ptr(ifa.ifa_name) }.to_string_lossy();
        if name != if_name {
            continue;
        }
        found = true;

        if ifa.ifa_addr.is_null() {
            continue;
        }
        let family = unsafe { (*ifa.ifa_addr).sa_family } as libc::c_int;

        if family == libc::AF_INET {
            let sa = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
            let ip = Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr));
            let mask = if !ifa.ifa_netmask.is_null() {
                let ma = unsafe { &*(ifa.ifa_netmask as *const libc::sockaddr_in) };
                Ipv4Addr::from(u32::from_be(ma.sin_addr.s_addr))
            } else {
                Ipv4Addr::new(255, 255, 255, 255)
            };
            info.ipv4_nets.push((ip, mask));
        } else if family == libc::AF_INET6 {
            let sa = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
            let mut octets = sa.sin6_addr.s6_addr;
            // On BSD/macOS, KAME embeds the scope id in bytes 2..4 of fe80:: addresses.
            if octets[0] == 0xfe && (octets[1] & 0xc0) == 0x80 {
                octets[2] = 0;
                octets[3] = 0;
            }
            let ip = Ipv6Addr::from(octets);
            let mask = if !ifa.ifa_netmask.is_null() {
                let ma = unsafe { &*(ifa.ifa_netmask as *const libc::sockaddr_in6) };
                Ipv6Addr::from(ma.sin6_addr.s6_addr)
            } else {
                Ipv6Addr::from([0xffu8; 16])
            };
            info.ipv6_nets.push((ip, mask));
        } else {
            #[cfg(target_os = "linux")]
            if family == libc::AF_PACKET {
                let sll = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_ll) };
                if sll.sll_halen == 6 {
                    let mut mac = [0u8; 6];
                    mac.copy_from_slice(&sll.sll_addr[..6]);
                    info.mac = Some(mac);
                }
            }
            #[cfg(target_os = "macos")]
            if family == libc::AF_LINK {
                let sdl = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_dl) };
                if sdl.sdl_alen == 6 {
                    let nlen = sdl.sdl_nlen as usize;
                    let data_ptr = sdl.sdl_data.as_ptr() as *const u8;
                    let mut mac = [0u8; 6];
                    unsafe {
                        ptr::copy_nonoverlapping(data_ptr.add(nlen), mac.as_mut_ptr(), 6);
                    }
                    info.mac = Some(mac);
                }
            }
        }
    }

    unsafe {
        libc::freeifaddrs(head);
    }

    if !found {
        return Err(format!("interface {if_name:?}: not found"));
    }
    Ok(info)
}

#[cfg(target_os = "windows")]
pub fn lookup_interface(if_name: &str) -> Result<InterfaceInfo, String> {
    use std::ffi::CStr;
    use std::ptr;

    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_INCLUDE_PREFIX, GetAdaptersAddresses,
        IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
    };

    let flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS;
    let mut buf_len: u32 = 16 * 1024;
    let mut buf: Vec<u8> = vec![0u8; buf_len as usize];

    for _ in 0..3 {
        let ret = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC),
                flags,
                ptr::null(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut buf_len,
            )
        };
        if ret == ERROR_SUCCESS {
            break;
        }
        if ret == ERROR_BUFFER_OVERFLOW {
            buf.resize(buf_len as usize, 0);
            continue;
        }
        return Err(format!("GetAdaptersAddresses failed with error {ret}"));
    }

    let stripped_query = if_name
        .strip_prefix(r"\Device\NPF_")
        .or_else(|| if_name.strip_prefix(r"\device\npf_"))
        .unwrap_or(if_name);

    let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !cur.is_null() {
        let adapter = unsafe { &*cur };
        cur = adapter.Next;

        let adapter_name = if adapter.AdapterName.is_null() {
            String::new()
        } else {
            unsafe { CStr::from_ptr(adapter.AdapterName as *const i8) }
                .to_string_lossy()
                .into_owned()
        };

        let friendly_name = if adapter.FriendlyName.is_null() {
            String::new()
        } else {
            unsafe {
                let mut len = 0usize;
                while *adapter.FriendlyName.add(len) != 0 {
                    len += 1;
                }
                let slice = std::slice::from_raw_parts(adapter.FriendlyName, len);
                String::from_utf16_lossy(slice)
            }
        };

        let matches = adapter_name.eq_ignore_ascii_case(stripped_query)
            || friendly_name.eq_ignore_ascii_case(if_name);
        if !matches {
            continue;
        }

        let mac = if adapter.PhysicalAddressLength == 6 {
            let mut m = [0u8; 6];
            m.copy_from_slice(&adapter.PhysicalAddress[..6]);
            Some(m)
        } else {
            None
        };

        let mut ipv4_nets = Vec::new();
        let mut ipv6_nets = Vec::new();
        let mut ua = adapter.FirstUnicastAddress;
        while !ua.is_null() {
            let entry = unsafe { &*ua };
            ua = entry.Next;
            let sa = entry.Address.lpSockaddr;
            if sa.is_null() {
                continue;
            }
            let family = unsafe { (*sa).sa_family };
            if family == AF_INET {
                let sin = unsafe { &*(sa as *const SOCKADDR_IN) };
                let b = unsafe { sin.sin_addr.S_un.S_un_b };
                let ip = Ipv4Addr::new(b.s_b1, b.s_b2, b.s_b3, b.s_b4);
                let mask = prefix_len_to_ipv4_mask(entry.OnLinkPrefixLength);
                ipv4_nets.push((ip, mask));
            } else if family == AF_INET6 {
                let sin6 = unsafe { &*(sa as *const SOCKADDR_IN6) };
                let ip = Ipv6Addr::from(unsafe { sin6.sin6_addr.u.Byte });
                let mask = prefix_len_to_ipv6_mask(entry.OnLinkPrefixLength);
                ipv6_nets.push((ip, mask));
            }
        }

        let mut gw_v4 = None;
        let mut gw_v6 = None;
        let mut gw = adapter.FirstGatewayAddress;
        while !gw.is_null() {
            let entry = unsafe { &*gw };
            gw = entry.Next;
            let sa = entry.Address.lpSockaddr;
            if sa.is_null() {
                continue;
            }
            let family = unsafe { (*sa).sa_family };
            if family == AF_INET && gw_v4.is_none() {
                let sin = unsafe { &*(sa as *const SOCKADDR_IN) };
                let b = unsafe { sin.sin_addr.S_un.S_un_b };
                gw_v4 = Some(Ipv4Addr::new(b.s_b1, b.s_b2, b.s_b3, b.s_b4));
            } else if family == AF_INET6 && gw_v6.is_none() {
                let sin6 = unsafe { &*(sa as *const SOCKADDR_IN6) };
                gw_v6 = Some(Ipv6Addr::from(unsafe { sin6.sin6_addr.u.Byte }));
            }
        }

        let pcap_name = if adapter_name.is_empty() {
            if_name.to_string()
        } else {
            format!(r"\Device\NPF_{adapter_name}")
        };

        return Ok(InterfaceInfo {
            name: if friendly_name.is_empty() {
                if_name.to_string()
            } else {
                friendly_name
            },
            pcap_name,
            mac,
            ipv4_nets,
            ipv6_nets,
            default_gateway_v4: gw_v4,
            default_gateway_v6: gw_v6,
        });
    }

    Err(format!(
        "interface {if_name:?} not found (use Windows adapter friendly name like \"Ethernet\" or \\Device\\NPF_{{GUID}})"
    ))
}

#[cfg(not(any(unix, target_os = "windows")))]
pub fn lookup_interface(if_name: &str) -> Result<InterfaceInfo, String> {
    Err(format!(
        "interface lookup for {if_name:?} is not supported on this OS"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mac_parse_and_format() {
        let mac = parse_mac("aa:bb:cc:dd:ee:ff").unwrap();
        assert_eq!(mac, [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        assert_eq!(format_mac(mac), "aa:bb:cc:dd:ee:ff");
        assert!(parse_mac("aa:bb:cc").is_err());
    }

    #[test]
    fn test_prefix_len_to_masks() {
        assert_eq!(prefix_len_to_ipv4_mask(0), Ipv4Addr::new(0, 0, 0, 0));
        assert_eq!(prefix_len_to_ipv4_mask(24), Ipv4Addr::new(255, 255, 255, 0));
        assert_eq!(
            prefix_len_to_ipv4_mask(32),
            Ipv4Addr::new(255, 255, 255, 255)
        );
        assert_eq!(
            prefix_len_to_ipv6_mask(64),
            "ffff:ffff:ffff:ffff::".parse::<Ipv6Addr>().unwrap()
        );
    }

    #[test]
    fn test_on_link_and_link_local() {
        let info = InterfaceInfo {
            name: "eth0".to_string(),
            pcap_name: "eth0".to_string(),
            mac: Some([1, 2, 3, 4, 5, 6]),
            ipv4_nets: vec![(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(255, 255, 255, 0))],
            ipv6_nets: vec![
                (
                    "2001:db8::2".parse().unwrap(),
                    "ffff:ffff:ffff:ffff::".parse().unwrap(),
                ),
                (
                    "fe80::1".parse().unwrap(),
                    "ffff:ffff:ffff:ffff::".parse().unwrap(),
                ),
            ],
            default_gateway_v4: None,
            default_gateway_v6: None,
        };
        assert!(info.on_link_v4(Ipv4Addr::new(10, 0, 0, 53)));
        assert!(!info.on_link_v4(Ipv4Addr::new(10, 0, 1, 53)));
        assert!(info.on_link_v6("2001:db8::53".parse().unwrap()));
        assert!(!info.on_link_v6("2001:db9::53".parse().unwrap()));
        assert_eq!(info.link_local_ipv6(), Some("fe80::1".parse().unwrap()));
    }
}
