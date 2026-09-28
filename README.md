# Network Sonification & Security Monitor

A cybersecurity network monitoring project that captures and analyzes
authorized network traffic and gradually transforms network activity
into meaningful visual and audio information.

The project is being developed incrementally, starting from a basic
packet-level network monitor and progressing toward an advanced
network security monitoring and sonification platform.

---

## Project Goal

The primary goal of this project is to understand network traffic at
the packet level and build a modular cybersecurity monitoring system.

The system is designed to progressively support:

- Capture network packets
- Parse packet information
- Analyze network traffic
- Monitor authorized network devices
- Identify unusual traffic patterns
- Convert network activity into sound
- Visualize network activity through a graphical dashboard
- Analyze PCAP and PCAPNG files
- Monitor system and process activity
- Perform statistical anomaly detection
- Provide real-time network security information

The project follows a modular architecture so that each capability
can be developed, tested, and extended independently.

---

# Current Version

## V1 — Basic Network Monitor

The current version focuses on the fundamentals of network packet
capture, packet parsing, and traffic statistics.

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
- Automated packet parser tests

### Current V1 Data Flow

```text
	Network Interface
       		|
       		v
	Packet Capture
       		|
       		v
	Packet Parser
       		|
       +--------------------+
       |                    |
       v                    v
Packet Information    Traffic Statistics
       |                    |
       +----------+---------+
                  |
                  v
           Terminal Monitor
```
# Architecture

The project uses a modular architecture where each component has a
specific responsibility.
```text
                    AUTHORIZED NETWORK
                           |
                           v
                +----------------------+
                |   NETWORK INTERFACE  |
                |      Kali Linux      |
                +----------+-----------+
                           |
                           v
                +----------------------+
                |    PACKET CAPTURE    |
                |        Scapy         |
                |                      |
                |  Capture raw packets |
                +----------+-----------+
                           |
                           v
                +----------------------+
                |    PACKET PARSER     |
                |                      |
                |  IP information      |
                |  Protocol detection  |
                |  Source port         |
                |  Destination port    |
                |  Packet size         |
                +----------+-----------+
                           |
                +----------+----------+
                |                     |
                v                     v
       +------------------+   +----------------------+
       | PACKET           |   | TRAFFIC STATISTICS   |
       | INFORMATION      |   |                      |
       |                  |   | Total packets        |
       | Source IP        |   | Total bytes          |
       | Destination IP   |   | Protocol counts      |
       | Protocol         |   | Top destinations     |
       | Source port      |   | Traffic analysis     |
       | Destination port |   |                      |
       | Packet size      |   |                      |
       +--------+---------+   +----------+-----------+
                |                        |
                +------------+-----------+
                             |
                             v
                   +---------------------+
                   |   TERMINAL MONITOR  |
                   |                     |
                   | Live packet display |
                   | Traffic statistics  |
                   +---------------------+
```
## Architecture Components

- Component		Responsibility
- Network Interface	Provides the network traffic to be monitored
- Packet Capture		Captures live packets using Scapy
- Packet Parser		Extracts useful information from captured packets
- Packet Information	Represents source, destination, protocol, ports, and size
- Traffic Statistics	Aggregates packet and traffic information
- Terminal Monitor	Displays live packets and traffic statistics

# Technology Stack

## Current V1
- Python 3
- Scapy — packet capture and packet analysis
- Pytest — automated testing
- Kali Linux — development and testing environment
- Git — version control
- GitHub — source-code repository

### Planned Technologies
- NumPy
- Pandas
- SoundDevice
- SciPy
- Plotly
- Streamlit
- psutil
- SQLite
- FastAPI
- WebSockets
- Machine Learning libraries

# Development Roadmap
```
V1
Basic Packet Monitor
       |
       v
V2
Traffic Analyzer & Device Monitor
       |
       v
V3
Network Sonification
       |
       v
V4
Security Monitor & Dashboard
       |
       v
V5
Advanced Network Security Platform
```
