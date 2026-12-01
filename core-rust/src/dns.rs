use thiserror::Error;

const IPV4_MIN_HEADER_LEN: usize = 20;
const UDP_HEADER_LEN: usize = 8;
const DNS_HEADER_LEN: usize = 12;
const DNS_PORT: u16 = 53;
const IP_PROTO_UDP: u8 = 17;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DnsError {
    #[error("packet too short")]
    Truncated,
    #[error("not an IPv4 packet")]
    NotIpv4,
    #[error("not a UDP/53 packet")]
    NotUdpDns,
    #[error("DNS packet is a response, not a query")]
    NotAQuery,
    #[error("DNS query has zero questions")]
    NoQuestions,
    #[error("malformed DNS QNAME or pointer loop")]
    InvalidQname,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQueryInfo {
    pub transaction_id: u16,
    pub domain: String,
    pub qtype: u16,
    pub qclass: u16,
    pub question_end_offset: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunIpv4UdpInfo {
    pub ihl: usize,
    pub src_ip: [u8; 4],
    pub dst_ip: [u8; 4],
    pub src_port: u16,
    pub dst_port: u16,
    pub udp_payload_offset: usize,
    pub udp_payload_len: usize,
}

/// Parse an RFC 1035 DNS query message into transaction ID, domain name, and question metadata.
pub fn parse_dns_query(dns: &[u8]) -> Result<DnsQueryInfo, DnsError> {
    if dns.len() < DNS_HEADER_LEN {
        return Err(DnsError::Truncated);
    }
    let tx_id = u16::from_be_bytes([dns[0], dns[1]]);
    let flags = u16::from_be_bytes([dns[2], dns[3]]);
    if (flags & 0x8000) != 0 {
        return Err(DnsError::NotAQuery);
    }
    let qdcount = u16::from_be_bytes([dns[4], dns[5]]);
    if qdcount == 0 {
        return Err(DnsError::NoQuestions);
    }

    let (domain, mut pos) = parse_qname(dns, DNS_HEADER_LEN)?;
    if pos + 4 > dns.len() {
        return Err(DnsError::Truncated);
    }
    let qtype = u16::from_be_bytes([dns[pos], dns[pos + 1]]);
    let qclass = u16::from_be_bytes([dns[pos + 2], dns[pos + 3]]);
    pos += 4;

    Ok(DnsQueryInfo {
        transaction_id: tx_id,
        domain,
        qtype,
        qclass,
        question_end_offset: pos,
    })
}

fn parse_qname(dns: &[u8], start: usize) -> Result<(String, usize), DnsError> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = start;
    let mut end_offset: Option<usize> = None;
    let mut jumps = 0u8;
    let mut total_len = 0usize;

    loop {
        if pos >= dns.len() {
            return Err(DnsError::Truncated);
        }
        let len_byte = dns[pos];
        if len_byte == 0 {
            if end_offset.is_none() {
                end_offset = Some(pos + 1);
            }
            break;
        }
        if (len_byte & 0xC0) == 0xC0 {
            if pos + 1 >= dns.len() {
                return Err(DnsError::Truncated);
            }
            if end_offset.is_none() {
                end_offset = Some(pos + 2);
            }
            let ptr = (((len_byte & 0x3F) as usize) << 8) | (dns[pos + 1] as usize);
            if ptr >= dns.len() {
                return Err(DnsError::InvalidQname);
            }
            jumps += 1;
            if jumps > 16 {
                return Err(DnsError::InvalidQname);
            }
            pos = ptr;
            continue;
        }
        if (len_byte & 0xC0) != 0 {
            return Err(DnsError::InvalidQname);
        }

        let label_len = len_byte as usize;
        pos += 1;
        if pos + label_len > dns.len() {
            return Err(DnsError::Truncated);
        }
        total_len += label_len + 1;
        if total_len > 255 {
            return Err(DnsError::InvalidQname);
        }
        let label = std::str::from_utf8(&dns[pos..pos + label_len])
            .map_err(|_| DnsError::InvalidQname)?
            .to_ascii_lowercase();
        labels.push(label);
        pos += label_len;
    }

    if labels.is_empty() {
        return Err(DnsError::InvalidQname);
    }
    Ok((labels.join("."), end_offset.unwrap_or(pos + 1)))
}

/// Build an RFC 1035 NXDOMAIN (RCODE=3) DNS response for a valid DNS query packet.
pub fn build_nxdomain_dns_response(query_dns: &[u8]) -> Result<Vec<u8>, DnsError> {
    let info = parse_dns_query(query_dns)?;
    let question_len = info.question_end_offset - DNS_HEADER_LEN;
    let mut out = Vec::with_capacity(DNS_HEADER_LEN + question_len);

    // Transaction ID
    out.extend_from_slice(&query_dns[0..2]);
    // Flags: QR=1, Opcode=copied, AA=0, TC=0, RD=copied, RA=1, Z=0, RCODE=3 (NXDOMAIN)
    let rd = query_dns[2] & 0x01;
    let opcode = query_dns[2] & 0x78;
    out.push(0x80 | opcode | rd);
    out.push(0x83); // RA=1, RCODE=3
                    // QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    // Echo Question section verbatim
    out.extend_from_slice(&query_dns[DNS_HEADER_LEN..info.question_end_offset]);
    Ok(out)
}

/// Inspect a raw IPv4 packet captured from Android VpnService TUN and extract UDP/53 offsets.
pub fn parse_ipv4_udp_dns(packet: &[u8]) -> Result<TunIpv4UdpInfo, DnsError> {
    if packet.len() < IPV4_MIN_HEADER_LEN {
        return Err(DnsError::Truncated);
    }
    let version = packet[0] >> 4;
    if version != 4 {
        return Err(DnsError::NotIpv4);
    }
    let ihl = ((packet[0] & 0x0F) as usize) * 4;
    if ihl < IPV4_MIN_HEADER_LEN || packet.len() < ihl + UDP_HEADER_LEN {
        return Err(DnsError::Truncated);
    }
    let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if total_len < ihl + UDP_HEADER_LEN || total_len > packet.len() {
        return Err(DnsError::Truncated);
    }
    if packet[9] != IP_PROTO_UDP {
        return Err(DnsError::NotUdpDns);
    }

    let mut src_ip = [0u8; 4];
    let mut dst_ip = [0u8; 4];
    src_ip.copy_from_slice(&packet[12..16]);
    dst_ip.copy_from_slice(&packet[16..20]);

    let udp_start = ihl;
    let src_port = u16::from_be_bytes([packet[udp_start], packet[udp_start + 1]]);
    let dst_port = u16::from_be_bytes([packet[udp_start + 2], packet[udp_start + 3]]);
    if dst_port != DNS_PORT {
        return Err(DnsError::NotUdpDns);
    }
    let udp_len = u16::from_be_bytes([packet[udp_start + 4], packet[udp_start + 5]]) as usize;
    if udp_len < UDP_HEADER_LEN || udp_start + udp_len > total_len {
        return Err(DnsError::Truncated);
    }

    Ok(TunIpv4UdpInfo {
        ihl,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        udp_payload_offset: udp_start + UDP_HEADER_LEN,
        udp_payload_len: udp_len - UDP_HEADER_LEN,
    })
}

/// Wrap a DNS payload into a valid IPv4 + UDP reply packet reversing src/dst endpoints.
pub fn build_ipv4_udp_dns_reply(req_info: &TunIpv4UdpInfo, dns_payload: &[u8]) -> Vec<u8> {
    let udp_len = UDP_HEADER_LEN + dns_payload.len();
    let total_len = IPV4_MIN_HEADER_LEN + udp_len;
    let mut pkt = vec![0u8; total_len];

    // IPv4 header (20 bytes)
    pkt[0] = 0x45; // Version 4, IHL 5 (20 bytes)
    pkt[1] = 0x00; // DSCP/ECN
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&[0x00, 0x01]); // Identification
    pkt[6..8].copy_from_slice(&[0x40, 0x00]); // Don't Fragment
    pkt[8] = 64; // TTL
    pkt[9] = IP_PROTO_UDP;
    pkt[12..16].copy_from_slice(&req_info.dst_ip); // Reply source = original DNS dst
    pkt[16..20].copy_from_slice(&req_info.src_ip); // Reply dest = client TUN IP

    let ip_csum = ipv4_checksum(&pkt[0..IPV4_MIN_HEADER_LEN]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    // UDP header (8 bytes)
    let u = IPV4_MIN_HEADER_LEN;
    pkt[u..u + 2].copy_from_slice(&req_info.dst_port.to_be_bytes());
    pkt[u + 2..u + 4].copy_from_slice(&req_info.src_port.to_be_bytes());
    pkt[u + 4..u + 6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[u + 8..].copy_from_slice(dns_payload);

    let udp_csum = udp_ipv4_checksum(req_info.dst_ip, req_info.src_ip, &pkt[u..]);
    pkt[u + 6..u + 8].copy_from_slice(&udp_csum.to_be_bytes());

    pkt
}

fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, _) = header.as_chunks::<2>();
    for chunk in chunks {
        sum += u16::from_be_bytes(*chunk) as u32;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn udp_ipv4_checksum(src_ip: [u8; 4], dst_ip: [u8; 4], udp_segment: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (src_chunks, _) = src_ip.as_chunks::<2>();
    for chunk in src_chunks {
        sum += u16::from_be_bytes(*chunk) as u32;
    }
    let (dst_chunks, _) = dst_ip.as_chunks::<2>();
    for chunk in dst_chunks {
        sum += u16::from_be_bytes(*chunk) as u32;
    }
    sum += IP_PROTO_UDP as u32;
    sum += udp_segment.len() as u32;

    let (udp_chunks, rem) = udp_segment.as_chunks::<2>();
    for (idx, chunk) in udp_chunks.iter().enumerate() {
        if idx != 3 {
            // Skip checksum field bytes 6..8
            sum += u16::from_be_bytes(*chunk) as u32;
        }
    }
    if let Some(&last) = rem.first() {
        sum += (last as u32) << 8;
    }

    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    let res = !(sum as u16);
    if res == 0 {
        0xFFFF
    } else {
        res
    }
}
