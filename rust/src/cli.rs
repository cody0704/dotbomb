use std::net::IpAddr;
use std::time::Duration;

/// Version string injected at compile time by `build.rs`.
pub const VERSION: &str = env!("DOTBOMB_VERSION");

/// Supported stress-test modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Dns,
    Dnssec,
    Tcp,
    TcpFake,
    Dot,
    Doh,
    DohGet,
    All,
}

impl Mode {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "dns" => Some(Self::Dns),
            "dnssec" => Some(Self::Dnssec),
            "tcp" => Some(Self::Tcp),
            "tcpfake" => Some(Self::TcpFake),
            "dot" => Some(Self::Dot),
            "doh" => Some(Self::Doh),
            "dohg" => Some(Self::DohGet),
            "all" => Some(Self::All),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dns => "dns",
            Self::Dnssec => "dnssec",
            Self::Tcp => "tcp",
            Self::TcpFake => "tcpfake",
            Self::Dot => "dot",
            Self::Doh => "doh",
            Self::DohGet => "dohg",
            Self::All => "all",
        }
    }

    pub fn default_port(self) -> u16 {
        match self {
            Self::Dns | Self::Dnssec | Self::Tcp | Self::TcpFake => 53,
            Self::Dot => 853,
            Self::Doh | Self::DohGet => 443,
            Self::All => 0,
        }
    }
}

/// Validated CLI configuration matching Go `dotbomb` flags 1:1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliConfig {
    pub mode: Mode,
    pub reply_wait_secs: u64,
    pub concurrency: usize,
    pub total_request: usize,
    pub request_ip: String,
    pub request_port: u16,
    pub domain_file: String,

    // Stress
    pub tps: u64,
    pub inflight: usize,
    pub ignore_response: bool,
    pub duration: Option<Duration>,

    // Fake
    pub fake_if: String,
    pub fake_ip: String,
    pub rfipv4: bool,
    pub rfipv6: bool,
}

/// Result of parsing command-line arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseOutcome {
    Run(CliConfig),
    PrintAndExit(String),
}

/// Go-compatible usage banner printed when mandatory flags are omitted or `-h` is passed.
pub fn usage_text() -> String {
    [
        "Example: dotbomb -m dot -c 10 -n 100 -r 8.8.8.8 -p 853 -f domains.txt",
        "-v [Version]",
        "-tps [TPS] <Number> Default: 30",
        "-m [Mode] Default: dot, Option: dot / doh (POST) / dohg (GET) / dns / dnssec / tcp / tcpfake (raw TCP inject, no handshake; needs -finet) / all (fan out across DNS+DNSSEC+DoT+DoH)",
        "-c [Concurrency] <Number>",
        "-wait [Reply timeout] <Second>",
        "-n [request] <Number>",
        "-timeout [Run length] like 30s / 5m / 1h (requires -tps; overrides -n)",
        "-inflight [In-flight queries per DoT/DoH/TCP worker] Default: 1",
        "-ignore [Ignore DNS/TCP response (send-only)]",
        "-r <Server IP>",
        "-p <Port: DoT 853 / DoH 443 / DNS 53>",
        "-f <DomainList File Path>",
        "-finet <Fake source network interface>",
        "-fip <Fake source IP/prefix>",
        "-rfipv4 [Sequential spoofed IPv4 sweep per worker (-m dns -finet)]",
        "-rfipv6 [Sequential spoofed IPv6 sweep per worker (-m dns -finet)]",
    ]
    .join("\n")
}

/// Parses and validates CLI arguments (excluding `argv[0]`), supporting Go-style
/// single-dash long flags (`-tps`, `-finet`, `-rfipv4`) as well as `--long` and
/// `-flag=value`.
pub fn parse_args<S: AsRef<str>>(args: &[S]) -> Result<ParseOutcome, String> {
    let mut version = false;
    let mut mode_str = "dot".to_string();
    let mut reply_wait: u64 = 1;
    let mut concurrency: usize = 1;
    let mut total_request: usize = 1;
    let mut request_ip = String::new();
    let mut request_port: u16 = 0;
    let mut domain_file = String::new();

    let mut tps: u64 = 30;
    let mut tps_set = false;
    let mut duration: Option<Duration> = None;
    let mut inflight: usize = 1;
    let mut ignore_response = false;

    let mut fake_if = String::new();
    let mut fake_ip = String::new();
    let mut rfipv4 = false;
    let mut rfipv6 = false;

    let mut idx = 0;
    while idx < args.len() {
        let raw = args[idx].as_ref();
        idx += 1;

        if raw == "--" {
            break;
        }
        let Some(stripped) = raw.strip_prefix("--").or_else(|| raw.strip_prefix('-')) else {
            return Err(format!("unexpected positional argument: {raw}"));
        };
        if stripped.is_empty() {
            return Err("unexpected bare '-' argument".to_string());
        }

        let (name, inline_val) = match stripped.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (stripped, None),
        };

        let mut next_val = |flag_name: &str| -> Result<String, String> {
            if let Some(v) = inline_val {
                Ok(v.to_string())
            } else if idx < args.len() {
                let v = args[idx].as_ref().to_string();
                idx += 1;
                Ok(v)
            } else {
                Err(format!("flag needs an argument: -{flag_name}"))
            }
        };

        let parse_bool_flag = |flag_name: &str| -> Result<bool, String> {
            match inline_val {
                None => Ok(true),
                Some("true" | "1" | "t" | "T" | "TRUE" | "True") => Ok(true),
                Some("false" | "0" | "f" | "F" | "FALSE" | "False") => Ok(false),
                Some(other) => Err(format!("invalid boolean value {other:?} for -{flag_name}")),
            }
        };

        match name {
            "h" | "help" => return Ok(ParseOutcome::PrintAndExit(usage_text())),
            "v" => version = parse_bool_flag("v")?,
            "m" => mode_str = next_val("m")?,
            "wait" => {
                let s = next_val("wait")?;
                reply_wait = s
                    .parse::<u64>()
                    .map_err(|_| format!("invalid value {s:?} for -wait"))?;
            }
            "c" => {
                let s = next_val("c")?;
                concurrency = s
                    .parse::<usize>()
                    .map_err(|_| format!("invalid value {s:?} for -c"))?;
            }
            "n" => {
                let s = next_val("n")?;
                total_request = s
                    .parse::<usize>()
                    .map_err(|_| format!("invalid value {s:?} for -n"))?;
            }
            "r" => request_ip = next_val("r")?,
            "p" => {
                let s = next_val("p")?;
                request_port = s
                    .parse::<u16>()
                    .map_err(|_| format!("invalid value {s:?} for -p"))?;
            }
            "f" => domain_file = next_val("f")?,
            "tps" => {
                let s = next_val("tps")?;
                tps = s
                    .parse::<u64>()
                    .map_err(|_| format!("invalid value {s:?} for -tps"))?;
                tps_set = true;
            }
            "timeout" => {
                let s = next_val("timeout")?;
                let d = parse_go_duration(&s)
                    .map_err(|e| format!("invalid duration {s:?} for -timeout: {e}"))?;
                if !d.is_zero() {
                    duration = Some(d);
                }
            }
            "inflight" => {
                let s = next_val("inflight")?;
                inflight = s
                    .parse::<usize>()
                    .map_err(|_| format!("invalid value {s:?} for -inflight"))?;
            }
            "ignore" => ignore_response = parse_bool_flag("ignore")?,
            "finet" => fake_if = next_val("finet")?,
            "fip" => fake_ip = next_val("fip")?,
            "rfipv4" => rfipv4 = parse_bool_flag("rfipv4")?,
            "rfipv6" => rfipv6 = parse_bool_flag("rfipv6")?,
            other => return Err(format!("flag provided but not defined: -{other}")),
        }
    }

    if version {
        return Ok(ParseOutcome::PrintAndExit(VERSION.to_string()));
    }

    if !fake_if.is_empty() {
        if fake_ip.is_empty() && !rfipv4 && !rfipv6 {
            return Ok(ParseOutcome::PrintAndExit(
                "Fake need -finet with -fip, -rfipv4, or -rfipv6".to_string(),
            ));
        }
        if request_ip.is_empty() {
            return Ok(ParseOutcome::PrintAndExit(
                "Fake need -r (the target IP written into the spoofed frames, also used to auto-resolve the dst MAC)".to_string(),
            ));
        }
    } else if concurrency == 0 || total_request == 0 || request_ip.is_empty() || mode_str.is_empty()
    {
        return Ok(ParseOutcome::PrintAndExit(usage_text()));
    }

    let Some(mode) = Mode::parse(&mode_str) else {
        return Ok(ParseOutcome::PrintAndExit(
            "-m [Mode] Default: dot, Option: dot / doh / dohg / dns / dnssec / tcp / tcpfake / all"
                .to_string(),
        ));
    };

    if mode == Mode::TcpFake {
        if fake_if.is_empty() {
            return Ok(ParseOutcome::PrintAndExit(
                "-m tcpfake requires -finet (raw TCP injection needs an interface); also -fip and -r".to_string(),
            ));
        }
        if request_ip.is_empty() {
            return Ok(ParseOutcome::PrintAndExit(
                "-m tcpfake requires -r (the target IP written into the spoofed frames)"
                    .to_string(),
            ));
        }
        if let (Ok(fip), Ok(rip)) = (fake_ip.parse::<IpAddr>(), request_ip.parse::<IpAddr>())
            && fip.is_ipv4() != rip.is_ipv4()
        {
            return Ok(ParseOutcome::PrintAndExit(
                "-fip and -r must be the same address family (both IPv4 or both IPv6)".to_string(),
            ));
        }
    }

    if rfipv4 || rfipv6 {
        if rfipv4 && rfipv6 {
            return Ok(ParseOutcome::PrintAndExit(
                "-rfipv4 and -rfipv6 are mutually exclusive (pick one address family)".to_string(),
            ));
        }
        if fake_if.is_empty() {
            return Ok(ParseOutcome::PrintAndExit(
                "-rfipv4/-rfipv6 need -finet (a spoofed source sweep is only for the fake path)"
                    .to_string(),
            ));
        }
        if mode != Mode::Dns {
            return Ok(ParseOutcome::PrintAndExit(
                "-rfipv4/-rfipv6 are only supported with -m dns".to_string(),
            ));
        }
        let Ok(rip) = request_ip.parse::<IpAddr>() else {
            return Ok(ParseOutcome::PrintAndExit(
                "-rfipv4/-rfipv6 need -r (the target IP written into the spoofed frames)"
                    .to_string(),
            ));
        };
        if rfipv4 {
            if !rip.is_ipv4() {
                return Ok(ParseOutcome::PrintAndExit(
                    "-rfipv4 needs an IPv4 -r target".to_string(),
                ));
            }
            if !fake_ip.is_empty() && !fake_ip.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv4()) {
                return Ok(ParseOutcome::PrintAndExit(
                    "-rfipv4 with -fip needs an IPv4 source address (e.g. 10.0.0.0)".to_string(),
                ));
            }
        }
        if rfipv6 {
            if !rip.is_ipv6() {
                return Ok(ParseOutcome::PrintAndExit(
                    "-rfipv6 needs an IPv6 -r target".to_string(),
                ));
            }
            if !fake_ip.is_empty() && !fake_ip.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6()) {
                return Ok(ParseOutcome::PrintAndExit(
                    "-rfipv6 with -fip needs an IPv6 source prefix (e.g. 2001:db8::)".to_string(),
                ));
            }
        }
    } else if !fake_if.is_empty()
        && !fake_ip.is_empty()
        && let (Ok(fip), Ok(rip)) = (fake_ip.parse::<IpAddr>(), request_ip.parse::<IpAddr>())
        && fip.is_ipv4() != rip.is_ipv4()
    {
        return Ok(ParseOutcome::PrintAndExit(
            "-fip and -r must be the same address family (both IPv4 or both IPv6)".to_string(),
        ));
    }

    if ignore_response && mode != Mode::Dns && mode != Mode::Tcp {
        return Ok(ParseOutcome::PrintAndExit(
            "-ignore is only supported with -m dns or -m tcp".to_string(),
        ));
    }

    if request_port == 0 {
        request_port = mode.default_port();
    }

    if let Some(d) = duration {
        if !tps_set {
            return Ok(ParseOutcome::PrintAndExit(
                "-timeout requires -tps so the total query count can be derived".to_string(),
            ));
        }
        if tps == 0 || concurrency == 0 {
            return Ok(ParseOutcome::PrintAndExit(
                "-timeout needs a positive -tps and -c >= 1".to_string(),
            ));
        }
        let protocols = if mode == Mode::All { 4 } else { 1 };
        total_request = queries_per_worker(tps, d, protocols, concurrency);
    }

    Ok(ParseOutcome::Run(CliConfig {
        mode,
        reply_wait_secs: reply_wait,
        concurrency,
        total_request,
        request_ip,
        request_port,
        domain_file,
        tps,
        inflight,
        ignore_response,
        duration,
        fake_if,
        fake_ip,
        rfipv4,
        rfipv6,
    }))
}

/// Derives per-worker `-n` for `-timeout` duration mode, matching Go's `queriesPerWorker`.
pub fn queries_per_worker(tps: u64, d: Duration, protocols: usize, concurrency: usize) -> usize {
    let total = (tps as f64) * d.as_secs_f64();
    let denom = (protocols * concurrency) as f64;
    let derived = (total / denom).ceil() as usize;
    derived.max(1)
}

/// Parses Go `time.ParseDuration` strings such as `30s`, `5m`, `1h30m`, `500ms`, `1.5s`.
pub fn parse_go_duration(input: &str) -> Result<Duration, String> {
    let s = input.trim();
    if s.is_empty() {
        return Err("empty duration".to_string());
    }
    if s == "0" {
        return Ok(Duration::ZERO);
    }
    if s.starts_with('-') {
        return Err("negative duration not supported".to_string());
    }
    let s = s.strip_prefix('+').unwrap_or(s);

    let mut rest = s;
    let mut total_ns: f64 = 0.0;

    while !rest.is_empty() {
        let num_end = rest
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .ok_or_else(|| format!("missing unit in duration {input:?}"))?;
        if num_end == 0 {
            return Err(format!("expected number in duration {input:?}"));
        }
        let num_str = &rest[..num_end];
        let val: f64 = num_str
            .parse()
            .map_err(|_| format!("invalid number {num_str:?}"))?;
        rest = &rest[num_end..];

        let unit_end = rest
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(rest.len());
        let unit = &rest[..unit_end];
        rest = &rest[unit_end..];

        let mult_ns: f64 = match unit {
            "ns" => 1.0,
            "us" | "µs" | "μs" => 1_000.0,
            "ms" => 1_000_000.0,
            "s" => 1_000_000_000.0,
            "m" => 60.0 * 1_000_000_000.0,
            "h" => 3600.0 * 1_000_000_000.0,
            _ => return Err(format!("unknown unit {unit:?}")),
        };
        total_ns += val * mult_ns;
    }

    if !total_ns.is_finite() || total_ns < 0.0 || total_ns > (u64::MAX as f64) {
        return Err("duration overflow".to_string());
    }
    Ok(Duration::from_nanos(total_ns.round() as u64))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_queries_per_worker() {
        assert_eq!(queries_per_worker(1000, Duration::from_secs(2), 1, 4), 500);
        assert_eq!(queries_per_worker(1000, Duration::from_secs(2), 4, 4), 125);
        assert_eq!(queries_per_worker(1000, Duration::from_secs(1), 1, 3), 334);
        assert_eq!(queries_per_worker(1, Duration::from_secs(1), 1, 100), 1);
        assert_eq!(
            queries_per_worker(1000, Duration::from_secs(300), 1, 10),
            30_000
        );
    }

    #[test]
    fn test_parse_go_duration() {
        assert_eq!(parse_go_duration("0").unwrap(), Duration::ZERO);
        assert_eq!(parse_go_duration("30s").unwrap(), Duration::from_secs(30));
        assert_eq!(parse_go_duration("5m").unwrap(), Duration::from_secs(300));
        assert_eq!(
            parse_go_duration("1h30m10s").unwrap(),
            Duration::from_secs(5410)
        );
        assert_eq!(
            parse_go_duration("1.5s").unwrap(),
            Duration::from_millis(1500)
        );
        assert_eq!(
            parse_go_duration("250ms").unwrap(),
            Duration::from_millis(250)
        );
        assert!(parse_go_duration("-5s").is_err());
        assert!(parse_go_duration("10x").is_err());
    }

    #[test]
    fn test_parse_single_and_double_dash_flags() {
        let out = parse_args(&[
            "-m",
            "dns",
            "-c",
            "8",
            "-n",
            "1000",
            "-tps=600000",
            "--r",
            "192.0.2.1",
            "-f",
            "domains.txt",
            "-finet",
            "eth0",
            "-rfipv4",
        ])
        .unwrap();

        let ParseOutcome::Run(cfg) = out else {
            panic!("expected Run, got {out:?}");
        };
        assert_eq!(cfg.mode, Mode::Dns);
        assert_eq!(cfg.concurrency, 8);
        assert_eq!(cfg.total_request, 1000);
        assert_eq!(cfg.tps, 600_000);
        assert_eq!(cfg.request_port, 53);
        assert!(cfg.rfipv4);
        assert!(!cfg.rfipv6);
    }

    #[test]
    fn test_timeout_requires_explicit_tps() {
        let out = parse_args(&["-m", "dns", "-r", "8.8.8.8", "-timeout", "10s"]).unwrap();
        match out {
            ParseOutcome::PrintAndExit(msg) => assert!(msg.contains("-timeout requires -tps")),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn test_rfipv_family_and_mutual_exclusion() {
        let out = parse_args(&[
            "-m", "dns", "-r", "8.8.8.8", "-finet", "eth0", "-rfipv4", "-rfipv6",
        ])
        .unwrap();
        assert!(matches!(out, ParseOutcome::PrintAndExit(m) if m.contains("mutually exclusive")));

        let out = parse_args(&["-m", "dns", "-r", "8.8.8.8", "-finet", "eth0", "-rfipv6"]).unwrap();
        assert!(matches!(out, ParseOutcome::PrintAndExit(m) if m.contains("IPv6 -r")));

        let out = parse_args(&[
            "-m",
            "dns",
            "-r",
            "2001:db8::53",
            "-finet",
            "eth0",
            "-rfipv6",
        ])
        .unwrap();
        assert!(matches!(out, ParseOutcome::Run(cfg) if cfg.rfipv6 && cfg.fake_ip.is_empty()));
    }

    #[test]
    fn test_standalone_fip_family_mismatch() {
        let out = parse_args(&[
            "-m",
            "dns",
            "-r",
            "2001:db8::53",
            "-finet",
            "eth0",
            "-fip",
            "10.0.0.1",
        ])
        .unwrap();
        assert!(matches!(out, ParseOutcome::PrintAndExit(m) if m.contains("same address family")));
    }

    #[test]
    fn test_ignore_mode_restriction() {
        let out = parse_args(&["-m", "dot", "-r", "8.8.8.8", "-ignore"]).unwrap();
        assert!(matches!(out, ParseOutcome::PrintAndExit(m) if m.contains("-ignore is only")));
    }
}
