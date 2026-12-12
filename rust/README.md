# dotbomb (Rust)

Rust port of `dotbomb` with **100% Go CLI flag & report parity**, **zero OpenSSL**, and **OS-optimal L2 backends**:

| Platform | Fake-source TX (`-finet` / `-m tcpfake`) | ARP / NDP MAC Auto-Resolve | Runtime External Library |
| :--- | :--- | :--- | :--- |
| **Linux** | Pure-Rust `AF_PACKET` (`protocol=0`) `TPACKET_V2` `PACKET_TX_RING` mmap zero-copy + `sendmmsg` fallback | Pure-Rust `AF_PACKET` `SOCK_RAW` + `/proc/net/route` & `/proc/net/ipv6_route` | **None** (zero `libpcap`; static `musl` binary has zero `.so` deps) |
| **macOS** | `pcap` crate (non-promiscuous, drop-all BPF filter, `ENOBUFS` self-pacing) | `pcap` crate + `getifaddrs` | System `/usr/lib/libpcap.dylib` (preinstalled) |
| **Windows** | `pcap` crate (Npcap) | `pcap` crate + `GetAdaptersAddresses` (auto MAC + gateway) | [Npcap](https://npcap.com/) (`wpcap.dll`) |

Because `pcap` is declared under `[target.'cfg(not(target_os = "linux"))'.dependencies]`, Linux builds **never** compile or link `libpcap` (completely avoiding `libpcap.so.1` vs `libpcap.so.0.8` mismatches between RHEL/Rocky and Ubuntu/Debian), while macOS and Windows automatically use `libpcap` / Npcap.

## Key Features

- **No OpenSSL**: DoT (`tokio-rustls`) and DoH (`reqwest` HTTP/2) use `rustls` + `ring`.
- **Drop-in CLI parity**: Accepts Go single-dash flags (`-tps`, `-wait`, `-timeout`, `-inflight`, `-ignore`, `-finet`, `-fip`, `-rfipv4`, `-rfipv6`, `-m`, `-c`, `-n`, `-r`, `-p`, `-f`, `-v`) as well as `--long` and `-flag=val`.
- **Windows friendly interface names**: `-finet` on Windows accepts either an adapter friendly name (e.g. `-finet "Ethernet"`) or an Npcap device path (`\Device\NPF_{GUID}`).
- **Hybrid execution model**: High-TPS paths (UDP, DNSSEC, fake UDP, `tcpfake`, `tcp -ignore`) run on dedicated OS threads (`sendmmsg`/`recvmmsg` on Linux, `PACKET_TX_RING` for fake mode); multiplexed transports (`tcp`, `dot`, `doh`, `dohg`) run on `tokio`.

## Build & Test

```bash
cd rust

# Native release build (macOS uses system libpcap; Linux uses AF_PACKET)
cargo build --release
# Binary: rust/target/release/dotbomb

# Fully static Linux x86_64 binary (zero .so deps — runs on Rocky/RHEL/Ubuntu/Debian/Alpine)
# From macOS (requires `brew install FiloSottile/musl-cross/musl-cross` + `rustup target add x86_64-unknown-linux-musl`):
cargo build --release --target x86_64-unknown-linux-musl \
  --config 'target.x86_64-unknown-linux-musl.linker="x86_64-linux-musl-gcc"'

# From Linux (with musl-tools installed):
cargo build --release --target x86_64-unknown-linux-musl

# Windows (requires Npcap SDK; set LIB to the SDK Lib\x64 directory before building)
# PowerShell:
#   $env:LIB = "C:\npcap-sdk\Lib\x64;$env:LIB"
#   cargo build --release

# Unit + loopback integration tests (UDP, DNSSEC, TCP, DoT, DoH POST/GET)
cargo test

# Lint & formatting
cargo fmt --check
cargo clippy --all-targets
cargo clippy --target x86_64-unknown-linux-musl
```

## Example Usage

Identical to the Go CLI:

```bash
# Plain DNS UDP
./target/release/dotbomb -m dns -c 4 -n 1000 -tps 5000 -r 8.8.8.8 -f ../domains.txt

# DoT with pipelining
./target/release/dotbomb -m dot -c 4 -n 1000 -inflight 16 -tps 5000 -r 8.8.8.8 -f ../domains.txt

# Fake-source IPv4 sweep (Linux root / CAP_NET_RAW, macOS sudo, or Windows Admin + Npcap)
sudo ./target/release/dotbomb -m dns -c 8 -n 1000000 -tps 600000 -r 192.0.2.1 -f ../domains.txt -finet eth0 -rfipv4

# Fake-source IPv6 sweep
sudo ./target/release/dotbomb -m dns -c 8 -n 1000000 -tps 600000 -r 2001:db8::53 -f ../domains.txt -finet eth0 -rfipv6

# Raw TCP no-handshake injection
sudo ./target/release/dotbomb -m tcpfake -c 4 -n 1000 -tps 5000 -r 192.0.2.1 -f ../domains.txt -finet eth0 -fip 10.0.0.1
```
