use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use crate::dns_wire::{normalize_fqdn, qtype_from_str};

/// One entry parsed from the domain list file (`<domain.> <QTYPE>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainEntry {
    pub fqdn: String,
    pub qtype: u16,
    pub qtype_name: String,
}

/// Loads and validates a domain list file matching Go `main.go` semantics:
/// - whitespace-separated `<domain> <QTYPE>` per non-empty line
/// - QTYPE validated against the 16 supported types (case-insensitive)
/// - domain normalized to FQDN (trailing `.`)
pub fn load_domains<P: AsRef<Path>>(path: P) -> Result<Vec<DomainEntry>, String> {
    let path_ref = path.as_ref();
    let display = path_ref.display();
    let file = File::open(path_ref).map_err(|e| format!("open {display}: {e}"))?;
    parse_domains_reader(BufReader::new(file), &display.to_string())
}

pub fn parse_domains_reader<R: BufRead>(
    reader: R,
    source_name: &str,
) -> Result<Vec<DomainEntry>, String> {
    let mut entries = Vec::new();
    for (idx, line_res) in reader.lines().enumerate() {
        let line_no = idx + 1;
        let line = line_res.map_err(|e| format!("read {source_name}:{line_no}: {e}"))?;
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.is_empty() {
            continue;
        }
        if parts.len() < 2 {
            return Err(format!(
                "{source_name}:{line_no} invalid format (need \"<domain.> <QTYPE>\"): {line:?}"
            ));
        }
        let qtype_upper = parts[1].to_ascii_uppercase();
        let Some(qtype) = qtype_from_str(&qtype_upper) else {
            return Err(format!(
                "{source_name}:{line_no} unsupported qtype {:?} (see README for the supported list)",
                parts[1]
            ));
        };
        entries.push(DomainEntry {
            fqdn: normalize_fqdn(parts[0]),
            qtype,
            qtype_name: qtype_upper,
        });
    }

    if entries.is_empty() {
        return Err(format!("{source_name} does not have any domains"));
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn test_parse_domains_valid_and_normalizes_fqdn() {
        let input = "\n  example.com\t a \nwww.google.com. AAAA\n";
        let domains = parse_domains_reader(Cursor::new(input), "domains.txt").unwrap();
        assert_eq!(domains.len(), 2);
        assert_eq!(domains[0].fqdn, "example.com.");
        assert_eq!(domains[0].qtype, 1);
        assert_eq!(domains[1].fqdn, "www.google.com.");
        assert_eq!(domains[1].qtype, 28);
    }

    #[test]
    fn test_parse_domains_errors() {
        let bad_fmt = parse_domains_reader(Cursor::new("onlydomain\n"), "d.txt");
        assert!(bad_fmt.unwrap_err().contains("d.txt:1 invalid format"));

        let bad_qt = parse_domains_reader(Cursor::new("example.com BOGUS\n"), "d.txt");
        assert!(bad_qt.unwrap_err().contains("unsupported qtype"));

        let empty = parse_domains_reader(Cursor::new("   \n\n"), "d.txt");
        assert!(empty.unwrap_err().contains("does not have any domains"));
    }
}
