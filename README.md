# Network Sonification & Security Monitor

A cybersecurity network monitoring project that captures and analyzes
authorized network traffic and gradually converts network activity into
visual and audio information.

The project is being developed step-by-step from a basic packet monitor
into an advanced network security and sonification platform.

---

## Project Goal

The main goal of this project is to understand network traffic at the
packet level and build a system that can:

- Capture network packets
- Parse packet information
- Analyze network traffic
- Monitor devices on an authorized network
- Detect unusual traffic patterns
- Convert network activity into sound
- Visualize network activity through a graphical dashboard
- Analyze PCAP/PCAPNG traffic
- Monitor system and process activity
- Experiment with statistical anomaly detection

The project is designed as a learning-focused cybersecurity project while
following a modular architecture that can be expanded into a larger
security monitoring system.

---

# Current Version

## V1 — Basic Network Monitor

### Completed Features

- Live packet capture using Scapy
- IPv4 packet parsing
- TCP packet detection
- UDP packet detection
- ICMP packet detection
- Source IP extraction
- Destination IP extraction
- Source port extraction
- Destination port extraction
- Packet size calculation
- Protocol statistics
- Total packet counting
- Total byte counting
- Top destination tracking
- Automated parser tests

---

# Architecture

```text
                 Authorized Network
                         |
                         v
                +------------------+
                |  Packet Capture  |
                |     Scapy        |
                +--------+---------+
                         |
                         v
                +------------------+
                |  Packet Parser   |
                +--------+---------+
                         |
              +----------+----------+
              |                     |
              v                     v
      Packet Information      Traffic Statistics
              |                     |
              +----------+----------+
                         |
                         v
                  Terminal Monitor
