
from scapy.all import (
    IP, IPv6, TCP, UDP, ARP, Raw
)

from modules.protocol_detector import detect_protocol
from modules.dns_analyzer import analyze_dns_packet


def analyze_packet(packet):
    source_ip = "N/A"
    destination_ip = "N/A"
    source_port = "N/A"
    destination_port = "N/A"
    tcp_flags = "N/A"
    payload = "No readable payload"

    dns_details = None

    # Extract IP addresses
    if IP in packet:
        source_ip = packet[IP].src
        destination_ip = packet[IP].dst

    elif IPv6 in packet:
        source_ip = packet[IPv6].src
        destination_ip = packet[IPv6].dst

    # Extract ARP addresses
    if ARP in packet:
        source_ip = packet[ARP].psrc
        destination_ip = packet[ARP].pdst

    # Extract transport information
    if TCP in packet:
        source_port = packet[TCP].sport
        destination_port = packet[TCP].dport
        tcp_flags = str(packet[TCP].flags)

    elif UDP in packet:
        source_port = packet[UDP].sport
        destination_port = packet[UDP].dport

    # Analyse DNS traffic
    dns_details = analyze_dns_packet(packet)

    # Extract a limited payload preview
    if Raw in packet:
        raw_data = bytes(packet[Raw].load)
        preview = raw_data[:100]

        try:
            decoded = preview.decode("utf-8")
            payload = "".join(
                char if char.isprintable() else "."
                for char in decoded
            )
        except UnicodeDecodeError:
            payload = preview.hex()

        if len(raw_data) > 100:
            payload += "... [truncated]"

    return {
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "protocol": detect_protocol(packet),
        "source_port": source_port,
        "destination_port": destination_port,
        "tcp_flags": tcp_flags,
        "payload": payload,
        "packet_size": len(packet),
        "dns_details": dns_details
    }
