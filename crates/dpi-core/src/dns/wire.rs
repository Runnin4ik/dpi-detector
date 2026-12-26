use std::net::{Ipv4Addr, Ipv6Addr};
use url::Host;

use super::types::{DnsError, DnsRecord, DnsResponse};

/// DNS resource record type A: an IPv4 host address (RFC 1035).
pub const QTYPE_A: u16 = 1;
/// DNS resource record type CNAME: the canonical name of an alias (RFC 1035).
pub const QTYPE_CNAME: u16 = 5;
/// DNS resource record type TXT: one or more character strings (RFC 1035).
pub const QTYPE_TXT: u16 = 16;
/// DNS resource record type AAAA: an IPv6 host address (RFC 3596).
pub const QTYPE_AAAA: u16 = 28;

/// DNS class IN: the Internet class (RFC 1035).
pub const CLASS_IN: u16 = 1;

/// Encode domain name labels to RFC 1035 wire format with length prefixes.
pub fn encode_dns_name(domain: &str) -> Result<Vec<u8>, DnsError> {
    let domain = domain.trim().trim_end_matches('.');
    if domain.is_empty() {
        return Ok(vec![0]);
    }

    // Convert internationalized domains to ASCII punycode
    let ascii_domain = match Host::parse(domain) {
        Ok(Host::Domain(d)) => d,
        _ => domain.to_string(),
    };

    let mut buf = Vec::with_capacity((ascii_domain.len() + 2).min(255));
    for label in ascii_domain.split('.') {
        let len = label.len();
        if len == 0 {
            continue;
        }
        if len > 63 {
            return Err(DnsError::LabelTooLong);
        }
        // RFC 1035 §2.3.4: total wire length including the trailing 0 root label is <= 255.
        if buf.len() + 1 + len >= 255 {
            return Err(DnsError::NameTooLong);
        }
        buf.push(len as u8);
        buf.extend_from_slice(label.as_bytes());
    }

    buf.push(0);
    Ok(buf)
}

/// Construct a raw RFC 1035 DNS query packet.
pub fn build_dns_query(domain: &str, qtype: u16, tx_id: Option<u16>) -> Result<Vec<u8>, DnsError> {
    let tx_id = tx_id.unwrap_or_else(rand::random);
    let qname = encode_dns_name(domain)?;

    let mut packet = Vec::with_capacity(12 + qname.len() + 4);
    // Header (12 bytes)
    packet.extend_from_slice(&tx_id.to_be_bytes()); // ID
    packet.extend_from_slice(&0x0100u16.to_be_bytes()); // Flags: RD = 1 (Recursion Desired)
    packet.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    packet.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    packet.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    packet.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0

    // Question
    packet.extend_from_slice(&qname);
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&CLASS_IN.to_be_bytes());

    Ok(packet)
}

/// Skips a DNS name in wire format (including compression pointers).
/// Returns the offset immediately after the name field.
pub fn skip_dns_name(data: &[u8], mut offset: usize) -> Result<usize, DnsError> {
    let len = data.len();
    let mut wire_len: usize = 0;
    while offset < len {
        let length_byte = data[offset];
        if (length_byte & 0xC0) == 0xC0 {
            // Pointer is 2 bytes
            if offset + 2 > len {
                return Err(DnsError::Truncated(len));
            }
            return Ok(offset + 2);
        } else if (length_byte & 0xC0) != 0 {
            // RFC 1035 §4.1.4: top two bits 01 and 10 (0x40..=0xBF) are reserved.
            return Err(DnsError::LabelTooLong);
        } else if length_byte == 0 {
            return Ok(offset + 1);
        } else {
            let label_len = length_byte as usize;
            wire_len += 1 + label_len;
            if wire_len >= 255 {
                return Err(DnsError::NameTooLong);
            }
            offset += 1 + label_len;
            if offset > len {
                return Err(DnsError::Truncated(len));
            }
        }
    }
    Err(DnsError::Truncated(len))
}

/// Reads a DNS name, following compression pointers up to a maximum recursion depth.
/// Returns (decompressed_name, advanced_offset_after_root_pointer).
pub fn read_dns_name(data: &[u8], offset: usize) -> Result<(String, usize), DnsError> {
    read_dns_name_bounded(data, offset, data.len())
}

/// Reads a DNS name where non-pointer bytes before the first compression jump
/// must stay within `inline_end` (e.g. a CNAME's RDATA slice), while pointers
/// may still reference earlier labels anywhere in `data`.
fn read_dns_name_bounded(
    data: &[u8],
    mut offset: usize,
    inline_end: usize,
) -> Result<(String, usize), DnsError> {
    let inline_end = inline_end.min(data.len());
    let start_offset = offset;
    let mut labels = Vec::new();
    let mut wire_len: usize = 0;
    let mut jumped = false;
    let mut next_offset = offset;
    let mut jumps = 0;
    const MAX_JUMPS: usize = 12;
    let mut visited = [0usize; MAX_JUMPS];

    loop {
        let limit = if jumped { data.len() } else { inline_end };
        if offset >= limit {
            return Err(DnsError::Truncated(limit));
        }
        let byte = data[offset];
        if (byte & 0xC0) == 0xC0 {
            if offset + 2 > limit {
                return Err(DnsError::Truncated(limit));
            }
            if !jumped {
                next_offset = offset + 2;
                jumped = true;
            }
            let pointer = (((byte & 0x3F) as usize) << 8) | (data[offset + 1] as usize);
            if pointer >= data.len() {
                return Err(DnsError::InvalidPointer(pointer));
            }
            if pointer == start_offset
                || pointer == offset
                || visited[..jumps].contains(&pointer)
            {
                return Err(DnsError::PointerLoop);
            }
            if jumps >= MAX_JUMPS {
                return Err(DnsError::PointerLoop);
            }
            visited[jumps] = pointer;
            jumps += 1;
            offset = pointer;
        } else if (byte & 0xC0) != 0 {
            // RFC 1035 §4.1.4: top two bits 01 and 10 (0x40..=0xBF) are reserved.
            return Err(DnsError::LabelTooLong);
        } else if byte == 0 {
            if !jumped {
                next_offset = offset + 1;
            }
            return Ok((labels.join("."), next_offset));
        } else {
            let label_len = byte as usize;
            // RFC 1035 §2.3.4: decoded name wire length including trailing 0 is <= 255
            // (<= 253 printable characters).
            wire_len += 1 + label_len;
            if wire_len >= 255 {
                return Err(DnsError::NameTooLong);
            }
            offset += 1;
            if offset + label_len > limit {
                return Err(DnsError::Truncated(limit));
            }
            let label_str = String::from_utf8_lossy(&data[offset..offset + label_len]).into_owned();
            labels.push(label_str);
            offset += label_len;
        }
    }
}

/// Parses an RFC 1035 DNS response packet.
pub fn parse_dns_response(data: &[u8], expected_tx_id: Option<u16>) -> Result<DnsResponse, DnsError> {
    if data.len() < 12 {
        return Err(DnsError::Truncated(data.len()));
    }

    let tx_id = u16::from_be_bytes([data[0], data[1]]);
    if let Some(expected) = expected_tx_id
        && tx_id != expected
    {
        return Err(DnsError::MismatchedTxId {
            expected,
            actual: tx_id,
        });
    }

    let flags = u16::from_be_bytes([data[2], data[3]]);
    let qdcount = u16::from_be_bytes([data[4], data[5]]) as usize;
    let ancount = u16::from_be_bytes([data[6], data[7]]) as usize;
    let _nscount = u16::from_be_bytes([data[8], data[9]]) as usize;
    let _arcount = u16::from_be_bytes([data[10], data[11]]) as usize;

    let rcode = (flags & 0x000F) as u8;
    if rcode == 3 {
        return Err(DnsError::NxDomain);
    } else if rcode != 0 {
        return Err(DnsError::ServerFailure(rcode));
    }

    let mut offset = 12;

    // Skip Question section
    for _ in 0..qdcount {
        offset = skip_dns_name(data, offset)?;
        // skip QTYPE (2) and QCLASS (2)
        if offset + 4 > data.len() {
            return Err(DnsError::Truncated(data.len()));
        }
        offset += 4;
    }

    // Parse Answer section
    // `ancount` is a 16-bit field straight off the wire: a 12-byte datagram may
    // claim 65535 answers, and reserving for them is ~2 MiB on the live
    // UDP/DoH/DoT response path. A record needs at least 11 bytes here — a
    // one-byte root name plus the 10 fixed ones — so the packet's own length
    // bounds the reservation; the loop below still validates every record.
    let mut answers = Vec::with_capacity(ancount.min((data.len() - 12) / 11));
    for _ in 0..ancount {
        offset = skip_dns_name(data, offset)?;
        if offset + 10 > data.len() {
            return Err(DnsError::Truncated(data.len()));
        }

        let rtype = u16::from_be_bytes([data[offset], data[offset + 1]]);
        let _rclass = u16::from_be_bytes([data[offset + 2], data[offset + 3]]);
        let _ttl = u32::from_be_bytes([
            data[offset + 4],
            data[offset + 5],
            data[offset + 6],
            data[offset + 7],
        ]);
        let rdlength = u16::from_be_bytes([data[offset + 8], data[offset + 9]]) as usize;
        offset += 10;

        if offset + rdlength > data.len() {
            return Err(DnsError::Truncated(data.len()));
        }

        let rdata = &data[offset..offset + rdlength];

        match rtype {
            QTYPE_A if rdlength == 4 => {
                let ip = Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]);
                answers.push(DnsRecord::A(ip));
            }
            QTYPE_AAAA if rdlength == 16 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(rdata);
                let ip = Ipv6Addr::from(octets);
                answers.push(DnsRecord::AAAA(ip));
            }
            QTYPE_CNAME => {
                let (cname, _) = read_dns_name_bounded(data, offset, offset + rdlength)?;
                answers.push(DnsRecord::CNAME(cname));
            }
            QTYPE_TXT => {
                let mut txt_parts = Vec::new();
                let mut txt_offset = 0;
                while txt_offset < rdlength {
                    let str_len = rdata[txt_offset] as usize;
                    txt_offset += 1;
                    if txt_offset + str_len > rdlength {
                        return Err(DnsError::Truncated(data.len()));
                    }
                    let text = String::from_utf8_lossy(&rdata[txt_offset..txt_offset + str_len]).into_owned();
                    txt_parts.push(text);
                    txt_offset += str_len;
                }
                answers.push(DnsRecord::TXT(txt_parts));
            }
            _ => {
                answers.push(DnsRecord::Other {
                    rtype,
                    data: rdata.to_vec(),
                });
            }
        }

        offset += rdlength;
    }

    Ok(DnsResponse {
        tx_id,
        flags,
        rcode,
        answers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_dns_query_basic() {
        let query = build_dns_query("example.com", QTYPE_A, Some(0x1234)).unwrap();
        assert_eq!(&query[0..2], &[0x12, 0x34]); // ID
        assert_eq!(&query[2..4], &[0x01, 0x00]); // Flags (RD=1)
        assert_eq!(&query[4..6], &[0x00, 0x01]); // QDCOUNT=1
        assert_eq!(&query[6..12], &[0, 0, 0, 0, 0, 0]);

        // Question: 7'example' 3'com' 0
        assert_eq!(
            &query[12..25],
            &[7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0]
        );
        assert_eq!(&query[25..27], &[0x00, 0x01]); // QTYPE A
        assert_eq!(&query[27..29], &[0x00, 0x01]); // QCLASS IN
    }

    #[test]
    fn test_build_dns_query_idn() {
        let query = build_dns_query("пример.рф", QTYPE_A, Some(0xABCD)).unwrap();
        assert_eq!(&query[0..2], &[0xAB, 0xCD]);
        // Punycode for пример.рф starts with xn--
        let qname = &query[12..query.len() - 4];
        let qname_str = String::from_utf8_lossy(qname);
        assert!(qname_str.contains("xn--"));
    }

    #[test]
    fn test_parse_dns_response_a() {
        let mut response = Vec::new();
        // Header
        response.extend_from_slice(&[0x12, 0x34]); // ID
        response.extend_from_slice(&[0x81, 0x80]); // Flags: QR=1, RD=1, RA=1
        response.extend_from_slice(&[0x00, 0x01]); // QDCOUNT=1
        response.extend_from_slice(&[0x00, 0x01]); // ANCOUNT=1
        response.extend_from_slice(&[0x00, 0x00]); // NSCOUNT=0
        response.extend_from_slice(&[0x00, 0x00]); // ARCOUNT=0

        // Question
        response.extend_from_slice(&[7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0]);
        response.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);

        // Answer
        response.extend_from_slice(&[0xC0, 0x0C]); // Pointer to question name
        response.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // TYPE A, CLASS IN
        response.extend_from_slice(&[0x00, 0x00, 0x01, 0x2C]); // TTL 300
        response.extend_from_slice(&[0x00, 0x04]); // RDLENGTH 4
        response.extend_from_slice(&[93, 184, 216, 34]); // 93.184.216.34

        let parsed = parse_dns_response(&response, Some(0x1234)).unwrap();
        assert_eq!(parsed.answers.len(), 1);
        assert_eq!(
            parsed.answers[0],
            DnsRecord::A(Ipv4Addr::new(93, 184, 216, 34))
        );
    }

    #[test]
    fn test_parse_dns_response_aaaa() {
        let mut response = Vec::new();
        response.extend_from_slice(&[0x56, 0x78, 0x81, 0x80, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
        response.extend_from_slice(&[0xC0, 0x0C]);
        response.extend_from_slice(&[0x00, 0x1C, 0x00, 0x01]); // AAAA, IN
        response.extend_from_slice(&[0x00, 0x00, 0x00, 0x3C]); // TTL 60
        response.extend_from_slice(&[0x00, 0x10]); // RDLENGTH 16
        // 2606:2800:220:1:248:1893:25c8:1946
        let ipv6 = [0x26, 0x06, 0x28, 0x00, 0x02, 0x20, 0x00, 0x01, 0x02, 0x48, 0x18, 0x93, 0x25, 0xc8, 0x19, 0x46];
        response.extend_from_slice(&ipv6);

        let parsed = parse_dns_response(&response, Some(0x5678)).unwrap();
        assert_eq!(parsed.answers.len(), 1);
        assert_eq!(
            parsed.answers[0],
            DnsRecord::AAAA(Ipv6Addr::from(ipv6))
        );
    }

    #[test]
    fn test_parse_dns_response_nxdomain() {
        let mut response = Vec::new();
        response.extend_from_slice(&[0x11, 0x22, 0x81, 0x83, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        let err = parse_dns_response(&response, Some(0x1122)).unwrap_err();
        assert_eq!(err, DnsError::NxDomain);
    }

    #[test]
    fn test_parse_dns_response_ancount_is_bounded_by_packet() {
        // `ancount` is a 16-bit field straight off the wire, so a 12-byte
        // datagram may claim 65535 answers — reserving for them would be ~2 MiB
        // on the live UDP/DoH/DoT path, which is the whole memory budget of the
        // routers this build targets. The reservation is capped by what the
        // packet can hold, and the parse must reject the truncated claim
        // instead of panicking or allocating for it.
        let mut response = Vec::new();
        response.extend_from_slice(&[0x00, 0x01]); // ID
        response.extend_from_slice(&[0x81, 0x80]); // Flags: QR=1, RD=1, RA=1
        response.extend_from_slice(&[0x00, 0x00]); // QDCOUNT = 0
        response.extend_from_slice(&[0xFF, 0xFF]); // ANCOUNT = 65535
        response.extend_from_slice(&[0x00, 0x00]); // NSCOUNT = 0
        response.extend_from_slice(&[0x00, 0x00]); // ARCOUNT = 0
        assert_eq!(response.len(), 12);

        assert!(matches!(
            parse_dns_response(&response, None),
            Err(DnsError::Truncated(12))
        ));
    }

    #[test]
    fn test_parse_dns_response_cname_chain() {
        let mut response = Vec::new();
        response.extend_from_slice(&[0xAA, 0xBB, 0x81, 0x80, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00]);
        // Answer 1: CNAME
        response.extend_from_slice(&[3, b'f', b'o', b'o', 0]);
        response.extend_from_slice(&[0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C]);
        let cname_target = [3, b'b', b'a', b'r', 0];
        response.extend_from_slice(&[0x00, cname_target.len() as u8]);
        response.extend_from_slice(&cname_target);
        // Answer 2: A
        response.extend_from_slice(&[0xC0, 0x15]); // pointer to bar
        response.extend_from_slice(&[0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04]);
        response.extend_from_slice(&[1, 2, 3, 4]);

        let parsed = parse_dns_response(&response, Some(0xAABB)).unwrap();
        assert_eq!(parsed.answers.len(), 2);
        assert_eq!(parsed.answers[0], DnsRecord::CNAME("bar".to_string()));
        assert_eq!(parsed.answers[1], DnsRecord::A(Ipv4Addr::new(1, 2, 3, 4)));
    }

    #[test]
    fn test_parse_txt_response() {
        let mut response = Vec::new();
        response.extend_from_slice(&[0x33, 0x44, 0x81, 0x80, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
        response.extend_from_slice(&[0xC0, 0x0C]);
        response.extend_from_slice(&[0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C]);
        // TXT rdata: length-prefixed strings: 11'v=spf1 ~all'
        let txt = b"v=spf1 ~all";
        let mut rdata = vec![txt.len() as u8];
        rdata.extend_from_slice(txt);
        response.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        response.extend_from_slice(&rdata);

        let parsed = parse_dns_response(&response, Some(0x3344)).unwrap();
        assert_eq!(parsed.answers.len(), 1);
        assert_eq!(
            parsed.answers[0],
            DnsRecord::TXT(vec!["v=spf1 ~all".to_string()])
        );
    }

    #[test]
    fn test_dns_name_rejects_reserved_label_prefix() {
        // RFC 1035 §4.1.4 reserves label prefix bits 01 (0x40..=0x7F) and 10
        // (0x80..=0xBF); treating them as raw lengths would skip 64..191 bytes
        // into the next section or fail with a misleading truncation.
        for prefix in [0x40u8, 0x80u8, 0xBFu8] {
            let mut buf = vec![prefix];
            buf.resize(200, b'a');
            buf.push(0);
            assert_eq!(read_dns_name(&buf, 0), Err(DnsError::LabelTooLong));
            assert_eq!(skip_dns_name(&buf, 0), Err(DnsError::LabelTooLong));
        }
    }

    #[test]
    fn test_read_dns_name_eof_without_terminator() {
        // Previously fell out of the loop and returned Ok(("foo", 0)) when the
        // packet ended right after a label with no 0 root terminator.
        let unterminated = [3, b'f', b'o', b'o'];
        assert_eq!(
            read_dns_name(&unterminated, 0),
            Err(DnsError::Truncated(unterminated.len()))
        );
    }

    #[test]
    fn test_read_dns_name_rejects_pointer_amplification_and_loops() {
        // Self-pointer must be rejected as a loop.
        assert_eq!(read_dns_name(&[0xC0, 0x00], 0), Err(DnsError::PointerLoop));

        // Repeated pointer after a label must be caught as a loop.
        let looped = [3, b'a', b'b', b'c', 0xC0, 0x00];
        assert_eq!(read_dns_name(&looped, 0), Err(DnsError::PointerLoop));

        // Acyclic chain of 5 distinct 63-byte labels linked via pointers would
        // expand to 321 wire bytes (> 255) within MAX_JUMPS if uncapped.
        let mut pkt = Vec::new();
        let mut offsets = Vec::new();
        for i in 0..5u8 {
            offsets.push(pkt.len());
            pkt.push(63);
            pkt.extend_from_slice(&[b'a' + i; 63]);
            if i == 0 {
                pkt.push(0);
            } else {
                let prev = offsets[(i - 1) as usize] as u16;
                pkt.extend_from_slice(&(0xC000u16 | prev).to_be_bytes());
            }
        }
        assert_eq!(
            read_dns_name(&pkt, *offsets.last().unwrap()),
            Err(DnsError::NameTooLong)
        );
    }

    #[test]
    fn test_encode_dns_name_255_wire_byte_boundary() {
        // 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253 printable chars => 255 wire bytes
        // including the trailing 0 root label (RFC 1035 maximum).
        let exact_max = format!("{}.{}.{}.{}", "a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(61));
        let encoded = encode_dns_name(&exact_max).unwrap();
        assert_eq!(encoded.len(), 255);
        assert_eq!(encoded.last(), Some(&0));

        // One byte longer: 254 printable chars => 256 wire bytes (off-by-one
        // previously allowed this because `buf.len() > 255` ran before `push(0)`).
        let over_by_one = format!("{}.{}.{}.{}", "a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(62));
        assert_eq!(encode_dns_name(&over_by_one), Err(DnsError::NameTooLong));
    }

    #[test]
    fn test_parse_cname_rdata_bounded_by_rdlength() {
        // Malformed CNAME RDATA missing its 0 terminator followed immediately
        // by another RR must fail instead of reading past rdlength into RR 2.
        let mut response = Vec::new();
        response.extend_from_slice(&[0x12, 0x34, 0x81, 0x80, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00]);
        // Answer 1: CNAME with rdlength = 4 ([3, 'b', 'a', 'r'] — no 0 terminator)
        response.extend_from_slice(&[3, b'f', b'o', b'o', 0]);
        response.extend_from_slice(&[0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04]);
        response.extend_from_slice(&[3, b'b', b'a', b'r']);
        // Answer 2 starts with root label 0, which previously terminated the CNAME!
        response.extend_from_slice(&[0, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 1, 2, 3, 4]);

        assert!(matches!(
            parse_dns_response(&response, Some(0x1234)),
            Err(DnsError::Truncated(_))
        ));
    }

    #[test]
    fn test_parse_txt_truncated_character_string() {
        // TXT character-string length claims 20 bytes inside a 5-byte RDATA;
        // previously silently broke out and returned an empty TXT record.
        let mut response = Vec::new();
        response.extend_from_slice(&[0x77, 0x88, 0x81, 0x80, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
        response.extend_from_slice(&[0]); // root name
        response.extend_from_slice(&[0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C]);
        response.extend_from_slice(&[0x00, 0x05]); // RDLENGTH = 5
        response.extend_from_slice(&[20, b'a', b'b', b'c', b'd']); // claims 20 bytes, only 4 follow

        assert!(matches!(
            parse_dns_response(&response, Some(0x7788)),
            Err(DnsError::Truncated(n)) if n == response.len()
        ));
    }
}
