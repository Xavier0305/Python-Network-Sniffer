
from scapy.all import (
    ARP,
    DNS,
    ICMP,
    IP,
    IPv6,
    TCP,
    UDP,
    Raw
)


def detect_protocol(packet):
    """Identify the most specific protocol visible in a packet."""

    # ARP detection
    if ARP in packet:
        return "ARP"

    # DNS detection
    if DNS in packet:
        return "DNS"

    # IPv4 ICMP detection
    if ICMP in packet:
        return "ICMP"

    # IPv6 ICMP detection (Next Header = 58)
    if IPv6 in packet and packet[IPv6].nh == 58:
        return "ICMPv6"

    # TCP-based protocol detection
    if TCP in packet:

        raw_data = bytes(packet[Raw].load) if Raw in packet else b""

        http_signatures = (
            b"GET ",
            b"POST ",
            b"PUT ",
            b"DELETE ",
            b"HEAD ",
            b"OPTIONS ",
            b"PATCH ",
            b"HTTP/"
        )

        # HTTP signature detection
        if raw_data.startswith(http_signatures):
            return "HTTP"

        # TLS record detection
        if (
            len(raw_data) >= 3
            and raw_data[0] in (0x14, 0x15, 0x16, 0x17)
            and raw_data[1] == 0x03
            and raw_data[2] <= 0x04
        ):
            return "HTTPS/TLS"

        # Port-based detection
        if 443 in (packet[TCP].sport, packet[TCP].dport):
            return "HTTPS/TLS (port 443)"

        if 80 in (packet[TCP].sport, packet[TCP].dport):
            return "HTTP (port 80)"

        return "TCP"

    # UDP-based protocol detection
    if UDP in packet:

        if 443 in (packet[UDP].sport, packet[UDP].dport):
            return "QUIC (UDP/443)"

        return "UDP"

    # General IP detection
    if IPv6 in packet:
        return "IPv6"

    if IP in packet:
        return "IP"

    return "OTHER"
