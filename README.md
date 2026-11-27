# Network-Sniffer

A Python-based network packet capture and security monitoring tool built using **Scapy**. It captures live network traffic, analyzes packet metadata, identifies protocols, monitors traffic patterns, and generates alerts for selected suspicious network activities.

## Features

### 1. Live Packet Capture
- Capture real-time network traffic using Scapy.
- Monitor a specified network interface.
- Display packet timestamps and sizes.
- Extract source and destination IP addresses.
- Extract TCP and UDP port information.
- Display TCP flags and payload previews.

### 2. Protocol Detection
Identify commonly observed network protocols and traffic types:
- TCP
- UDP
- DNS
- HTTP
- HTTPS/TLS
- QUIC
- ICMP and ICMPv6
- ARP
- IPv6

Protocol identification uses packet headers and available signatures. Port-based classifications do not guarantee the exact application protocol.

### 3. DNS Analysis
- Identify DNS queries and responses.
- Extract queried domain names.
- Identify DNS query types.
- Inspect DNS response codes and answer records.
- Apply basic heuristics to flag potentially suspicious DNS queries.

### 4. Security Monitoring and Alerts
The alert engine monitors selected traffic patterns, including:
- Possible TCP port scanning.
- Possible UDP port scanning.
- High TCP connection-attempt activity.
- High outbound UDP activity.
- High outbound packet volume.
- Incomplete TCP handshakes.
- Potentially suspicious DNS queries.

Alerts include timestamps, severity, source IP addresses, and descriptions.

These detections use configurable thresholds and basic heuristics. They are not a replacement for a full intrusion detection system.

### 5. Traffic Statistics
- Total packets captured.
- Total data transferred.
- Protocol distribution.
- Top communicating IP addresses.
- Inbound and outbound traffic statistics.

### 6. Data Export and Logging
- Export captured packets as PCAP files.
- Record packet information in CSV files.
- Export generated security alerts as CSV reports.
- Analyze exported PCAP files using Wireshark.

## Technologies Used

- **Python 3**
- **Scapy** – Packet capture and analysis
- **CSV** – Packet and alert logging
- **Wireshark** – PCAP inspection and analysis
- **Git and GitHub** – Version control

## Project Structure

```text
Network-Sniffer/
│
├── main.py
├── config.py
├── requirements.txt
├── README.md
├── .gitignore
│
├── modules/
│   ├── __init__.py
│   ├── alert_engine.py
│   ├── csv_logger.py
│   ├── dns_analyzer.py
│   ├── packet_analyzer.py
│   ├── packet_capture.py
│   ├── protocol_detector.py
│   └── traffic_statistics.py
│
├── captures/
└── logs/
```

Capture and log directories are generated locally and excluded from GitHub.

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/Xavier0305/Python-Network-Sniffer.git
cd Python-Network-Sniffer
```

### 2. Create a virtual environment

```bash
python3 -m venv venv
```

### 3. Activate the environment

```bash
source venv/bin/activate
```

### 4. Install dependencies

```bash
pip install -r requirements.txt
```

## Configuration

Open `config.py` and configure:

- `NETWORK_INTERFACE` – Network interface to monitor.
- `LOCAL_IP` – Local device IP address.
- `PACKET_COUNT` – Number of packets to capture (`0` means unlimited).
- CSV logging and PCAP export settings.
- Log and capture directories.

Make sure the interface and local IP address match your current network configuration.

## Usage

Start packet capture and monitoring:

```bash
sudo ./venv/bin/python main.py
```

Press `CTRL + C` to stop capturing.

The application displays packet information and generated alerts in the terminal. At the end of capture, it exports available PCAP data, packet logs, and security alert reports.

## Testing

Generate ordinary network traffic by browsing websites or using commands such as:

```bash
ping -c 4 1.1.1.1
```

Generate DNS traffic:

```bash
nslookup example.com
```

Generate HTTPS traffic:

```bash
curl -I https://example.com
```

Observe the packets captured by the application.

Actual results depend on network connectivity, interface configuration, and the traffic visible to the capture interface.

## Limitations

- Encrypted TLS and QUIC payloads cannot generally be read as application plaintext.
- Protocol identification relies on packet metadata, ports, and available signatures.
- Security alerts use basic heuristics and may produce false positives or miss threats.
- Packet visibility depends on the network interface and capture permissions.
- The configured local IP address may need updating when the network changes.

## Security and Ethical Use

This project is intended for educational purposes and authorized network monitoring.

- Monitor only networks and devices you own or have permission to inspect.
- Avoid collecting or publishing private packet payloads.
- Never upload credentials, sensitive logs, or private packet captures to GitHub.

## Learning Objectives

- Understand packet structures and network protocols.
- Learn how data travels across networks.
- Gain practical experience with Python and Scapy.
- Analyze DNS, TCP, UDP, and other network traffic.
- Develop basic network security monitoring and detection capabilities.

---

**Author:** Xavier0305

**Repository:** https://github.com/Xavier0305/Python-Network-Sniffer
