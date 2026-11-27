
from collections import defaultdict, deque
from datetime import datetime, timedelta


class AlertEngine:
    """Detect suspicious network behaviour from live packet metadata."""

    def __init__(
        self,
        port_scan_threshold=15,
        connection_threshold=20,
        udp_threshold=100,
        traffic_threshold=150
    ):
        self.port_scan_threshold = port_scan_threshold
        self.connection_threshold = connection_threshold
        self.udp_threshold = udp_threshold
        self.traffic_threshold = traffic_threshold

        self.alerts = []

        self.syn_activity = defaultdict(deque)

        # Track TCP ports separately for each source/destination pair.
        self.port_activity = defaultdict(deque)

        self.udp_activity = defaultdict(deque)
        self.packet_activity = defaultdict(deque)

        self.alert_cooldowns = {}

        self.window = timedelta(seconds=60)
        self.cooldown = timedelta(seconds=60)

    def _clean_old_events(self, events, current_time):
        """Remove events outside the monitoring window."""

        cutoff = current_time - self.window

        while events and events[0][0] < cutoff:
            events.popleft()

    def _generate_alert(
        self,
        alert_type,
        source_ip,
        description,
        severity,
        destination_ip=None
    ):
        """Generate an alert with cooldown protection."""

        current_time = datetime.now()

        cooldown_key = (
            alert_type,
            source_ip,
            destination_ip
        )

        previous_alert = self.alert_cooldowns.get(cooldown_key)

        if (
            previous_alert
            and current_time - previous_alert < self.cooldown
        ):
            return None

        alert = {
            "timestamp": current_time.strftime("%Y-%m-%d %H:%M:%S"),
            "type": alert_type,
            "source_ip": source_ip,
            "description": description,
            "severity": severity
        }

        if destination_ip:
            alert["destination_ip"] = destination_ip

        self.alerts.append(alert)
        self.alert_cooldowns[cooldown_key] = current_time

        return alert

    def analyze_packet(self, details):
        """Analyse one captured packet for suspicious behaviour."""

        current_time = datetime.now()

        source_ip = details.get("source_ip", "N/A")
        destination_ip = details.get("destination_ip", "N/A")
        source_port = details.get("source_port", "N/A")
        destination_port = details.get("destination_port", "N/A")
        protocol = details.get("protocol", "OTHER")
        tcp_flags = details.get("tcp_flags", "N/A")
        packet_size = details.get("packet_size", 0)
        dns_details = details.get("dns_details")

        if source_ip == "N/A":
            return []

        generated_alerts = []

        # -----------------------------------------
        # 1. TCP SYN connection-attempt tracking
        # -----------------------------------------

        is_tcp = protocol in (
            "TCP",
            "HTTP",
            "HTTP (port 80)",
            "HTTPS/TLS",
            "HTTPS/TLS (port 443)"
        )

        is_syn = (
            "S" in str(tcp_flags)
            and "A" not in str(tcp_flags)
        )

        if is_tcp and is_syn:

            self.syn_activity[source_ip].append(
                (current_time, destination_ip, destination_port)
            )

            events = self.syn_activity[source_ip]
            self._clean_old_events(events, current_time)

            if len(events) >= self.connection_threshold:

                alert = self._generate_alert(
                    "HIGH_TCP_CONNECTION_ATTEMPTS",
                    source_ip,
                    (
                        f"Source initiated {len(events)} "
                        "TCP SYN attempts within 60 seconds."
                    ),
                    "MEDIUM"
                )

                if alert:
                    generated_alerts.append(alert)

            # -----------------------------------------
            # 2. TCP port scanning detection
            # -----------------------------------------

            if (
                destination_port != "N/A"
                and destination_ip != "N/A"
            ):

                try:
                    port = int(destination_port)

                    # Each destination machine has its own
                    # independent port-scan event queue.
                    scan_key = (source_ip, destination_ip)

                    self.port_activity[scan_key].append(
                        (current_time, port)
                    )

                    port_events = self.port_activity[scan_key]

                    self._clean_old_events(
                        port_events,
                        current_time
                    )

                    unique_ports = {
                        event[1] for event in port_events
                    }

                    if len(unique_ports) >= self.port_scan_threshold:

                        alert = self._generate_alert(
                            "POSSIBLE_TCP_PORT_SCAN",
                            source_ip,
                            (
                                f"Source initiated TCP SYN attempts "
                                f"to {len(unique_ports)} unique "
                                f"destination ports on {destination_ip} "
                                "within 60 seconds."
                            ),
                            "HIGH",
                            destination_ip=destination_ip
                        )

                        if alert:
                            generated_alerts.append(alert)

                except (ValueError, TypeError):
                    pass

        # -----------------------------------------
        # 3. UDP activity monitoring
        # -----------------------------------------

        if protocol in ("UDP", "QUIC (UDP/443)", "DNS"):

            self.udp_activity[source_ip].append(
                (current_time, destination_ip, destination_port)
            )

            events = self.udp_activity[source_ip]
            self._clean_old_events(events, current_time)

            if len(events) >= self.udp_threshold:

                alert = self._generate_alert(
                    "HIGH_UDP_ACTIVITY",
                    source_ip,
                    (
                        f"Source generated {len(events)} UDP packets "
                        "within 60 seconds."
                    ),
                    "MEDIUM"
                )

                if alert:
                    generated_alerts.append(alert)

        # -----------------------------------------
        # 4. Overall packet-volume monitoring
        # -----------------------------------------

        self.packet_activity[source_ip].append(
            (current_time, packet_size)
        )

        events = self.packet_activity[source_ip]
        self._clean_old_events(events, current_time)

        if len(events) >= self.traffic_threshold:

            total_bytes = sum(event[1] for event in events)

            alert = self._generate_alert(
                "HIGH_PACKET_VOLUME",
                source_ip,
                (
                    f"Source generated {len(events)} packets "
                    f"({total_bytes:,} bytes) within 60 seconds."
                ),
                "MEDIUM"
            )

            if alert:
                generated_alerts.append(alert)

        # -----------------------------------------
        # 5. Suspicious DNS activity
        # -----------------------------------------

        if dns_details and dns_details.get("suspicious"):

            reasons = ", ".join(
                dns_details.get("suspicious_reasons", [])
            )

            alert = self._generate_alert(
                "SUSPICIOUS_DNS",
                source_ip,
                (
                    f"Suspicious DNS query for "
                    f"{dns_details.get('domain', 'unknown')}. "
                    f"Reasons: {reasons}"
                ),
                "MEDIUM"
            )

            if alert:
                generated_alerts.append(alert)

        return generated_alerts

    def get_alerts(self):
        """Return all generated alerts."""

        return list(self.alerts)

    def display_alert(self, alert):
        """Display a security alert."""

        print("\n" + "!" * 65)
        print("                 SECURITY ALERT")
        print("!" * 65)

        print(f"Timestamp: {alert['timestamp']}")
        print(f"Alert Type: {alert['type']}")
        print(f"Source IP: {alert['source_ip']}")

        if "destination_ip" in alert:
            print(f"Destination IP: {alert['destination_ip']}")

        print(f"Severity: {alert['severity']}")
        print(f"Description: {alert['description']}")

        print("!" * 65)

    def display_summary(self):
        """Display the final security alert summary."""

        print("\n" + "=" * 65)
        print("                  ALERT SUMMARY")
        print("=" * 65)

        print(f"Total Alerts: {len(self.alerts)}")

        severity_counts = defaultdict(int)

        for alert in self.alerts:
            severity_counts[alert["severity"]] += 1

        for severity in ("HIGH", "MEDIUM", "LOW"):
            print(
                f"{severity} Severity: "
                f"{severity_counts[severity]}"
            )

        print("=" * 65)
