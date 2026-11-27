
from scapy.all import DNS, DNSQR, DNSRR


DNS_RECORD_TYPES = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    65: "HTTPS"
}

DNS_RESPONSE_CODES = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED"
}


def extract_domain(packet):
    """Extract the queried domain name."""

    if DNSQR not in packet or packet[DNS].qd is None:
        return "N/A"

    try:
        return packet[DNSQR].qname.decode(
            "utf-8", errors="replace"
        ).rstrip(".").lower()

    except (AttributeError, UnicodeDecodeError):
        return "N/A"


def extract_dns_answers(packet):
    """Extract DNS answer records."""

    answers = []

    if DNS not in packet or packet[DNS].an is None:
        return answers

    answer = packet[DNS].an

    for _ in range(int(packet[DNS].ancount or 0)):

        if not isinstance(answer, DNSRR):
            break

        record_type = int(answer.type)

        record_name = DNS_RECORD_TYPES.get(
            record_type, str(record_type)
        )

        answers.append({
            "type": record_name,
            "value": str(answer.rdata)
        })

        answer = answer.payload

    return answers


def detect_suspicious_domain(domain):
    """Apply basic domain heuristics and exclude common local discovery."""

    if domain == "N/A" or not domain:
        return []

    domain = domain.lower().rstrip(".")

    # Exclude common local discovery and reverse DNS domains.
    trusted_patterns = (
        ".local",
        "._dns-sd.",
        "._tcp.local",
        "._udp.local",
        ".in-addr.arpa",
        ".ip6.arpa"
    )

    if (
        domain.endswith(".local")
        or any(pattern in domain for pattern in trusted_patterns)
    ):
        return []

    reasons = []

    labels = domain.split(".")

    if len(domain) > 100:
        reasons.append("Unusually long domain name")

    if len(labels) > 8:
        reasons.append("Unusually high number of subdomains")

    if any(len(label) > 50 for label in labels):
        reasons.append("Unusually long domain label")

    if any("xn--" in label for label in labels):
        reasons.append("Contains internationalized domain encoding")

    return reasons


def analyze_dns_packet(packet):
    """Analyse a DNS packet and return structured information."""

    if DNS not in packet:
        return None

    dns = packet[DNS]

    message_type = "Response" if dns.qr == 1 else "Query"

    domain = extract_domain(packet)

    query_type = "N/A"

    if dns.qd is not None:
        query_type = DNS_RECORD_TYPES.get(
            int(dns.qd.qtype),
            str(int(dns.qd.qtype))
        )

    response_code = int(dns.rcode)

    answers = (
        extract_dns_answers(packet)
        if dns.qr == 1
        else []
    )

    suspicious_reasons = (
        detect_suspicious_domain(domain)
        if message_type == "Query"
        else []
    )

    return {
        "message_type": message_type,
        "domain": domain,
        "query_type": query_type,
        "response_code": (
            DNS_RESPONSE_CODES.get(
                response_code,
                f"UNKNOWN ({response_code})"
            )
            if message_type == "Response"
            else "N/A"
        ),
        "response_code_number": (
            response_code
            if message_type == "Response"
            else None
        ),
        "answers": answers,
        "answer_count": len(answers),
        "suspicious": bool(suspicious_reasons),
        "suspicious_reasons": suspicious_reasons
    }
