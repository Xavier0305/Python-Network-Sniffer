
from datetime import datetime
from pathlib import Path

from scapy.all import sniff, wrpcap

from modules.packet_analyzer import analyze_packet
from modules.traffic_statistics import TrafficStatistics
from modules.alert_engine import AlertEngine
from modules.csv_logger import CSVLogger

from config import (
    CAPTURE_DIRECTORY,
    ENABLE_PCAP_EXPORT,
    ENABLE_CSV_LOGGING
)


class PacketCapture:

    def __init__(self, interface, packet_count=0):
        self.interface = interface
        self.packet_count = packet_count
        self.total_packets = 0
        self.running = False

        self.captured_packets = []
        self.csv_logger = None

        self.statistics = TrafficStatistics()
        self.alert_engine = AlertEngine()

    def process_packet(self, packet):
        self.total_packets += 1

        # Store original packets for PCAP export.
        if ENABLE_PCAP_EXPORT:
            self.captured_packets.append(packet)

        # Analyse captured packet.
        details = analyze_packet(packet)

        # Update traffic statistics.
        self.statistics.record_packet(details)

        # Log packet to CSV.
        if self.csv_logger:
            self.csv_logger.log_packet(
                self.total_packets,
                details
            )

        # Analyse suspicious activity.
        alerts = self.alert_engine.analyze_packet(details)

        print("\n" + "=" * 65)
        print(f"Packet Number: {self.total_packets}")
        print(
            f"Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
        )
        print(f"Packet Size: {details['packet_size']} bytes")
        print(f"Source IP: {details['source_ip']}")
        print(f"Destination IP: {details['destination_ip']}")
        print(f"Protocol: {details['protocol']}")
        print(f"Source Port: {details['source_port']}")
        print(f"Destination Port: {details['destination_port']}")
        print(f"TCP Flags: {details['tcp_flags']}")
        print(f"Payload: {details['payload']}")

        # Display DNS analysis.
        dns = details.get("dns_details")

        if dns:
            print("\n--- DNS ANALYSIS ---")
            print(f"Message Type: {dns['message_type']}")
            print(f"Domain: {dns['domain']}")
            print(f"Query Type: {dns['query_type']}")

            if dns["message_type"] == "Response":
                print(f"Response Code: {dns['response_code']}")
                print(f"Answer Count: {dns['answer_count']}")

                for answer in dns["answers"]:
                    print(
                        f"  {answer['type']} -> {answer['value']}"
                    )

            if dns["suspicious"]:
                print("WARNING: Suspicious DNS pattern detected!")

                for reason in dns["suspicious_reasons"]:
                    print(f"  - {reason}")
            else:
                print("Suspicious: No basic heuristic triggered")

        # Display generated security alerts.
        for alert in alerts:
            self.alert_engine.display_alert(alert)

    def export_pcap(self):
        """Save captured packets to a PCAP file."""

        if not ENABLE_PCAP_EXPORT:
            print("\nPCAP export is disabled in config.py.")
            return

        if not self.captured_packets:
            print("\nNo packets available for PCAP export.")
            return

        capture_directory = Path(CAPTURE_DIRECTORY)
        capture_directory.mkdir(parents=True, exist_ok=True)

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")

        filename = f"capture_{self.interface}_{timestamp}.pcap"
        filepath = capture_directory / filename

        try:
            wrpcap(str(filepath), self.captured_packets)

            print("\n--- PCAP EXPORT ---")
            print(f"Packets exported: {len(self.captured_packets)}")
            print(f"File saved: {filepath}")

        except Exception as error:
            print(f"\nPCAP export failed: {error}")

    def start_capture(self):
        self.running = True

        print("=" * 65)
        print("             ADVANCED NETWORK SNIFFER")
        print("=" * 65)
        print(f"Network Interface: {self.interface}")
        print("Starting packet capture...")
        print("Security monitoring: ENABLED")
        print(
            f"PCAP export: "
            f"{'ENABLED' if ENABLE_PCAP_EXPORT else 'DISABLED'}"
        )
        print(
            f"CSV logging: "
            f"{'ENABLED' if ENABLE_CSV_LOGGING else 'DISABLED'}"
        )
        print("Press CTRL+C to stop.\n")

        try:
            # Initialise CSV logger.
            if ENABLE_CSV_LOGGING:
                self.csv_logger = CSVLogger()
                print(f"CSV log file: {self.csv_logger.filepath}")

            sniff(
                iface=self.interface,
                prn=self.process_packet,
                count=self.packet_count,
                store=False
            )

        except KeyboardInterrupt:
            print("\nPacket capture stopped.")

        except PermissionError:
            print("\nPermission denied. Try running with sudo.")

        except Exception as error:
            print(f"\nCapture error: {error}")

        finally:
            self.running = False

            # Close CSV logger.
            if self.csv_logger:
                self.csv_logger.close()

            # Export captured packets.
            self.export_pcap()

            print("\n" + "=" * 65)
            print(f"Total packets captured: {self.total_packets}")

            self.statistics.display_summary()
            self.alert_engine.display_summary()

            print("=" * 65)
