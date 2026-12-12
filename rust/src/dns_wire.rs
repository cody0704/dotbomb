/// Fixed size of a DNS message header (RFC 1035 §4.1.1).
pub const HEADER_LEN: usize = 12;

/// EDNS0 OPT record type (RFC 6891).
const TYPE_OPT: u16 = 41;

/// DNS class IN.
const CLASS_IN: u16 = 1;

/// Maps supported QTYPE names (uppercase) to their IANA DNS RR type numbers,
/// matching Go's `stress.QType`.
pub fn qtype_from_str(name: &str) -> Option<u16> {
    match name {
        "A" => Some(1),
        "NS" => Some(2),
        "CNAME" => Some(5),
        "SOA" => Some(6),
        "PTR" => Some(12),
        "MX" => Some(15),
        "TXT" => Some(16),
        "AAAA" => Some(28),
        "SRV" => Some(33),
        "NAPTR" => Some(35),
        "DS" => Some(43),
        "DNSKEY" => Some(48),
        "TLSA" => Some(52),
        "SPF" => Some(99),
        "ANY" => Some(255),
        "CAA" => Some(257),
        _ => None,
    }
}

/// Ensures a domain name ends with a trailing `.` (matching `dns.Fqdn`).
pub fn normalize_fqdn(name: &str) -> String {
    if name.ends_with('.') {
        name.to_string()
    } else {
        format!("{name}.")
    }
}

/// Encodes a standard recursive DNS query (`RD=1`, `QDCOUNT=1`) in wire format.
/// When `dnssec` is true, appends an EDNS0 OPT pseudo-RR with UDP payload size
/// 4096 and the DNSSEC OK (`DO=1`) bit set — identical to Go's `DNSSEC` pre-pack.
pub fn pack_query(fqdn: &str, qtype: u16, txid: u16, dnssec: bool) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(64);

    // Header (12 bytes): ID, Flags(RD=1), QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0/1
    out.extend_from_slice(&txid.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&(u16::from(dnssec)).to_be_bytes());

    // QNAME
    encode_qname(fqdn, &mut out)?;

    // QTYPE + QCLASS=IN
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());

    if dnssec {
        // EDNS0 OPT RR: root name (0), TYPE=OPT(41), CLASS=4096, TTL=0x0000_8000 (DO=1), RDLEN=0
        out.push(0);
        out.extend_from_slice(&TYPE_OPT.to_be_bytes());
        out.extend_from_slice(&4096u16.to_be_bytes());
        out.extend_from_slice(&0x0000_8000u32.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
    }

    Ok(out)
}

fn encode_qname(fqdn: &str, out: &mut Vec<u8>) -> Result<(), String> {
    let trimmed = fqdn.trim_end_matches('.');
    if trimmed.is_empty() {
        out.push(0);
        return Ok(());
    }
    let start_len = out.len();
    for label in trimmed.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() {
            return Err(format!("empty label in domain name {fqdn:?}"));
        }
        if bytes.len() > 63 {
            return Err(format!("label exceeds 63 bytes in domain name {fqdn:?}"));
        }
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    out.push(0);
    if out.len() - start_len > 255 {
        return Err(format!("encoded domain exceeds 255 bytes: {fqdn:?}"));
    }
    Ok(())
}

/// Wraps a wire-format DNS message with the 2-byte big-endian TCP length prefix (RFC 7766).
pub fn frame_tcp(msg: &[u8]) -> Vec<u8> {
    let mut framed = Vec::with_capacity(2 + msg.len());
    framed.extend_from_slice(&(msg.len() as u16).to_be_bytes());
    framed.extend_from_slice(msg);
    framed
}

/// Reads the DNS header ANCOUNT field (bytes 6..8) without parsing RR sets.
#[inline]
pub fn has_answer(reply: &[u8]) -> bool {
    reply.len() >= HEADER_LEN && u16::from_be_bytes([reply[6], reply[7]]) > 0
}

/// Reads the 16-bit DNS transaction ID from bytes 0..2.
#[inline]
pub fn read_txid(msg: &[u8]) -> Option<u16> {
    (msg.len() >= 2).then(|| u16::from_be_bytes([msg[0], msg[1]]))
}

/// Patches the 16-bit DNS transaction ID at bytes 0..2 in place.
#[inline]
pub fn patch_txid(msg: &mut [u8], txid: u16) {
    if msg.len() >= 2 {
        let b = txid.to_be_bytes();
        msg[0] = b[0];
        msg[1] = b[1];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pack_query_basic() {
        let pkt = pack_query("example.com.", 1, 0x1234, false).unwrap();
        // 12 hdr + (1+7+1+3+1=13) qname + 4 qtype/qclass = 29 bytes
        assert_eq!(pkt.len(), 29);
        assert_eq!(&pkt[0..2], &[0x12, 0x34]); // TXID
        assert_eq!(&pkt[2..4], &[0x01, 0x00]); // RD=1
        assert_eq!(&pkt[4..6], &[0x00, 0x01]); // QDCOUNT=1
        assert_eq!(&pkt[10..12], &[0x00, 0x00]); // ARCOUNT=0
        assert_eq!(&pkt[12..25], b"\x07example\x03com\x00");
        assert_eq!(&pkt[25..29], &[0x00, 0x01, 0x00, 0x01]); // A IN
    }

    #[test]
    fn test_pack_query_dnssec_opt() {
        let pkt = pack_query("example.com.", 28, 0xabcd, true).unwrap();
        assert_eq!(pkt.len(), 29 + 11);
        assert_eq!(&pkt[10..12], &[0x00, 0x01]); // ARCOUNT=1
        assert_eq!(
            &pkt[29..40],
            &[
                0x00, 0x00, 0x29, 0x10, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00
            ]
        );
    }

    #[test]
    fn test_has_answer_and_txid() {
        let mut msg = [0u8; 12];
        patch_txid(&mut msg, 0xBEEF);
        assert_eq!(read_txid(&msg), Some(0xBEEF));
        assert!(!has_answer(&msg));
        msg[7] = 1;
        assert!(has_answer(&msg));
        assert!(!has_answer(&msg[..11]));
    }

    #[test]
    fn test_all_16_qtypes_present() {
        let all = [
            "A", "AAAA", "CNAME", "MX", "NS", "TXT", "SRV", "PTR", "SOA", "DNSKEY", "DS", "CAA",
            "NAPTR", "TLSA", "SPF", "ANY",
        ];
        for qt in all {
            assert!(qtype_from_str(qt).is_some(), "missing {qt}");
        }
    }
}
