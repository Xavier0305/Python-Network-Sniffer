
import csv
from datetime import datetime
from pathlib import Path

from config import LOG_DIRECTORY


class CSVLogger:
    """Save analysed packet information to a CSV file."""

    def __init__(self):
        log_directory = Path(LOG_DIRECTORY)
        log_directory.mkdir(parents=True, exist_ok=True)

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        filename = f"packet_log_{timestamp}.csv"

        self.filepath = log_directory / filename

        self.file = open(
            self.filepath,
            mode="w",
            newline="",
            encoding="utf-8"
        )

        self.writer = csv.DictWriter(
            self.file,
            fieldnames=[
                "timestamp",
                "packet_number",
                "packet_size",
                "source_ip",
                "destination_ip",
                "protocol",
                "source_port",
                "destination_port",
                "tcp_flags",
                "dns_domain",
                "dns_message_type",
                "dns_query_type",
                "dns_response_code",
                "dns_suspicious"
            ]
        )

        self.writer.writeheader()
        self.file.flush()

    def log_packet(self, packet_number, details):
        """Write one analysed packet to the CSV file."""

        dns = details.get("dns_details") or {}

        row = {
            "timestamp": datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S.%f"
            ),
            "packet_number": packet_number,
            "packet_size": details.get("packet_size", 0),
            "source_ip": details.get("source_ip", "N/A"),
            "destination_ip": details.get("destination_ip", "N/A"),
            "protocol": details.get("protocol", "OTHER"),
            "source_port": details.get("source_port", "N/A"),
            "destination_port": details.get("destination_port", "N/A"),
            "tcp_flags": details.get("tcp_flags", "N/A"),
            "dns_domain": dns.get("domain", "N/A"),
            "dns_message_type": dns.get("message_type", "N/A"),
            "dns_query_type": dns.get("query_type", "N/A"),
            "dns_response_code": dns.get("response_code", "N/A"),
            "dns_suspicious": dns.get("suspicious", False)
        }

        self.writer.writerow(row)
        self.file.flush()

    def close(self):
        """Close the CSV file safely."""

        if not self.file.closed:
            self.file.close()
