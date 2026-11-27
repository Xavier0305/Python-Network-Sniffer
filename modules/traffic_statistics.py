
from collections import Counter, defaultdict


class TrafficStatistics:
    """Track live network traffic statistics."""

    def __init__(self):
        self.total_packets = 0
        self.total_bytes = 0

        self.protocol_counts = Counter()

        self.source_ip_counts = Counter()
        self.destination_ip_counts = Counter()

        self.ip_packet_counts = Counter()
        self.ip_bytes_sent = defaultdict(int)
        self.ip_bytes_received = defaultdict(int)

    def record_packet(self, details):
        """Record statistics from one analysed packet."""

        source_ip = details.get("source_ip", "N/A")
        destination_ip = details.get("destination_ip", "N/A")
        protocol = details.get("protocol", "OTHER")
        packet_size = details.get("packet_size", 0)

        self.total_packets += 1
        self.total_bytes += packet_size

        # Protocol distribution
        self.protocol_counts[protocol] += 1

        # Source IP statistics
        if source_ip != "N/A":
            self.source_ip_counts[source_ip] += 1
            self.ip_packet_counts[source_ip] += 1
            self.ip_bytes_sent[source_ip] += packet_size

        # Destination IP statistics
        if destination_ip != "N/A":
            self.destination_ip_counts[destination_ip] += 1
            self.ip_packet_counts[destination_ip] += 1
            self.ip_bytes_received[destination_ip] += packet_size

    def get_protocol_distribution(self):
        """Return protocol counts."""

        return dict(self.protocol_counts.most_common())

    def get_top_communicating_ips(self, limit=10):
        """Return the most frequently observed IP addresses."""

        results = []

        for ip, packet_count in self.ip_packet_counts.most_common(limit):
            results.append({
                "ip": ip,
                "packets": packet_count,
                "bytes_sent": self.ip_bytes_sent[ip],
                "bytes_received": self.ip_bytes_received[ip]
            })

        return results

    def get_summary(self):
        """Return a complete snapshot of traffic statistics."""

        return {
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "total_megabytes": round(
                self.total_bytes / (1024 * 1024), 4
            ),
            "protocol_distribution": self.get_protocol_distribution(),
            "top_communicating_ips": self.get_top_communicating_ips()
        }

    def display_summary(self):
        """Display traffic statistics in the terminal."""

        summary = self.get_summary()

        print("\n" + "=" * 65)
        print("                 TRAFFIC STATISTICS")
        print("=" * 65)

        print(f"Total Packets: {summary['total_packets']}")
        print(f"Total Data: {summary['total_bytes']:,} bytes")
        print(f"Total Data: {summary['total_megabytes']} MB")

        print("\n--- PROTOCOL DISTRIBUTION ---")

        for protocol, count in summary["protocol_distribution"].items():
            percentage = (
                count / self.total_packets * 100
                if self.total_packets else 0
            )

            print(
                f"{protocol:<20} {count:>8} packets "
                f"({percentage:.2f}%)"
            )

        print("\n--- TOP COMMUNICATING IP ADDRESSES ---")

        for entry in summary["top_communicating_ips"]:
            print(f"\nIP Address: {entry['ip']}")
            print(f"Packets Observed: {entry['packets']}")
            print(f"Bytes Sent: {entry['bytes_sent']:,}")
            print(f"Bytes Received: {entry['bytes_received']:,}")

        print("=" * 65)
