# Network Sonification & Security Monitor

A Python-based network monitoring and security analysis application that transforms network activity into audio signals while providing traffic statistics, device visibility, security event detection, and an interactive dashboard.

## Screenshots

### Dashboard Overview

![Dashboard Overview](docs/screenshots/dashboard-overview.png)

### Live Network Traffic

![Live Network Traffic](docs/screenshots/live-traffic.png)

### Security Monitoring

![Security Monitoring](docs/screenshots/security-monitoring.png)

### Terminal Monitoring

![Terminal Monitoring](docs/screenshots/terminal-monitor.png)

## Overview

Network Sonification & Security Monitor combines network packet analysis, real-time traffic monitoring, audio sonification, and security event detection in a modular Python application.

The system captures and parses network packets, analyzes traffic patterns, observes devices from captured traffic, generates audio feedback, and presents monitoring information through a terminal interface and a Streamlit dashboard. It also includes offline packet-capture analysis and reporting capabilities.

## Features

### Network Packet Capture

- Live network packet capture using Scapy.
- Structured packet parsing and analysis.
- Source and destination IP address inspection.
- Protocol, port, and packet-size information.
- Support for authorized network monitoring.

### Traffic Analysis

- Total packet and byte counters.
- Packets-per-second and bytes-per-second statistics.
- Protocol distribution analysis.
- Frequently observed service and destination-port statistics.
- Traffic summaries for monitoring and investigation.

### Device Monitoring

- Tracking of IP addresses observed in captured traffic.
- Association of available MAC address information with observed devices.
- Per-device packet counts.
- Device information displayed through monitoring output.

Device visibility depends on the traffic observed by the application and the information available in captured packets.

### Audio Sonification

- Audio feedback based on network activity.
- Protocol-to-frequency mapping.
- Service-aware sonification mapping.
- Background audio processing using a queue and worker thread.
- Separation of audio mapping and sound generation components.

Sonification provides an additional way to observe network activity alongside conventional visual monitoring.

### Security Event Detection

- Configured packet-level security detection rules.
- Unusual-port detection.
- Traffic-spike monitoring.
- Security events with severity, timestamps, messages, and available network context.
- Recent security event tracking.
- Cooldown handling to reduce repeated traffic-spike alerts.

Security events are indicators for investigation and should not be treated as definitive proof of malicious activity.

### Interactive Dashboard

- Visual network monitoring interface.
- Traffic statistics and protocol information.
- Observed device information.
- Security event visibility.
- Support for available live monitoring and offline analysis workflows.

### Offline PCAP Analysis

- Analysis of supported PCAP and PCAPNG files.
- Packet parsing from saved captures.
- Traffic summaries and protocol analysis.
- Offline investigation without requiring a new live capture.
- CSV export for supported analysis results.

### Anomaly Analysis and Reporting

- Configured traffic anomaly analysis.
- CSV report generation.
- Security-related reporting for supported workflows.
- Separation of analysis and reporting components.

### System Metrics

- Host-level system metrics through the project's system monitoring component.
- Integration with the wider monitoring architecture.

Available metrics depend on the operating system and installed dependencies.

## Architecture

The project follows a modular structure that separates packet capture, analysis, audio processing, security detection, and dashboard functionality.

```text
Network Sonification & Security Monitor
│
├── Packet Capture
│   ├── Live Capture
│   ├── Capture Management
│   └── Packet Parsing
│
├── Traffic Analysis
│   ├── Traffic Statistics
│   ├── Protocol and Service Analysis
│   ├── Offline PCAP Analysis
│   ├── Anomaly Detection
│   └── Report Export
│
├── Device Discovery
│   └── Observed Device Tracking
│
├── Audio Sonification
│   ├── Sonification Mapping
│   ├── Sonification Engine
│   └── Sound Engine
│
├── Security Monitoring
│   ├── Security Detector
│   └── Security Event Model
│
├── Dashboard
│   ├── Dashboard Interface
│   ├── Dashboard Controller
│   ├── Dashboard State
│   └── Packet Log
│
├── System Metrics
│
└── Automated Tests
```

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core application logic |
| Scapy | Packet capture and packet analysis |
| Streamlit | Interactive dashboard |
| Pandas | Tabular data handling and reporting workflows |
| Plotly | Data visualization where used |
| Pytest | Automated testing |
| CSV | Analysis report export |
| Git and GitHub | Version control and project hosting |

The application also uses Python threading and queue-based processing for supported background tasks.

## Project Structure

```text
network-sonification-security-monitor/
│
├── app/
│   ├── analysis/
│   │   ├── anomaly_detector.py
│   │   ├── offline_pcap_analyzer.py
│   │   ├── packet_parser.py
│   │   ├── report_exporter.py
│   │   ├── traffic_analyzer.py
│   │   └── traffic_stats.py
│   │
│   ├── audio/
│   │   ├── sonification_engine.py
│   │   ├── sonification_mapper.py
│   │   └── sound_engine.py
│   │
│   ├── capture/
│   │   ├── capture_manager.py
│   │   └── packet_capture.py
│   │
│   ├── dashboard/
│   │   ├── legacy/
│   │   │   └── offline_pcap_analyzer_page.py
│   │   ├── dashboard.py
│   │   ├── dashboard_controller.py
│   │   ├── dashboard_state.py
│   │   └── packet_log.py
│   │
│   ├── discovery/
│   │   └── device_monitor.py
│   │
│   ├── security/
│   │   ├── security_detector.py
│   │   └── security_event.py
│   │
│   └── system/
│       └── system_metrics.py
│
├── captures/
├── data/
│   └── sample/
├── docs/
│   └── screenshots/
├── pages/
├── reports/
├── tests/
├── dashboard_app.py
├── main.py
├── requirements.txt
└── README.md
```

## Installation

### Prerequisites

- Python compatible with the project's dependencies.
- Git.
- Required Python packages from `requirements.txt`.
- Appropriate permissions for live packet capture.
- An audio output device for sonification.

### Clone the Repository

```bash
git clone https://github.com/Choudhary-Harish/network-sonification-security-monitor.git
cd network-sonification-security-monitor
```

### Create a Virtual Environment

On Linux:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### Install Dependencies

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

## Usage

### Terminal Monitoring

```bash
python main.py
```

This starts the terminal monitoring workflow for packet capture, traffic statistics, observed devices, audio sonification, and security event reporting.

Live capture requires a supported network interface and the necessary permissions.

### Dashboard

```bash
streamlit run dashboard_app.py
```

Open the local URL provided by Streamlit to access the dashboard.

### Offline Packet Analysis

Use the application's available offline analysis workflow to inspect a supported PCAP or PCAPNG capture file and review the resulting traffic information and reports.

## Testing

Run the automated test suite:

```bash
pytest -v
```

Run individual test modules when validating a specific component:

```bash
pytest -v tests/test_security_detector.py
pytest -v tests/test_parser.py
pytest -v tests/test_offline_pcap_analyzer.py
```

The test suite covers supported behavior across packet capture, parsing, traffic analysis, device monitoring, security detection, dashboard logic, and offline analysis.

## Typical Workflow

1. Start the terminal monitor or dashboard.
2. Capture authorized network traffic or load a saved capture.
3. Inspect packet information and traffic statistics.
4. Review protocol distribution and observed devices.
5. Listen to audio feedback when sonification is enabled.
6. Examine security events and investigate unusual patterns.
7. Export supported analysis results when required.
8. Stop the monitoring session and review the results.

## Security and Responsible Use

This project is intended for educational use, authorized network monitoring, defensive security research, and troubleshooting.

- Monitor only networks and devices you own or have permission to inspect.
- Treat packet captures as potentially sensitive data.
- Avoid publishing captures or reports containing private information.
- Investigate security alerts before drawing conclusions.
- Follow applicable laws and organizational policies.

## Future Improvements

Potential areas for further development include:

- More customizable dashboard layouts and visualizations.
- Additional configurable security detection rules.
- Improved traffic anomaly analysis.
- Advanced packet filtering and search.
- More report formats and export options.
- Enhanced capture-health monitoring.
- Expanded automated tests and platform compatibility.
- Configurable network interfaces and audio mappings.
- Additional documentation and sample datasets.

## Learning Outcomes

This project demonstrates practical work with:

- Network packet capture and parsing.
- Protocol and service analysis.
- Python modular application design.
- Threading and background task processing.
- Audio generation and sonification.
- Security event modeling and detection rules.
- Interactive dashboard development.
- Offline packet analysis and reporting.
- Automated testing with Pytest.
- Git and GitHub workflows.

## Contributing

Contributions and suggestions are welcome.

1. Fork the repository.
2. Create a branch for your changes.
3. Implement the changes and add tests where appropriate.
4. Run the test suite.
5. Submit a pull request describing the changes.

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.

## Author

**Harish Choudhary**

GitHub: [Choudhary-Harish](https://github.com/Choudhary-Harish)

## Summary

Network Sonification & Security Monitor is a modular Python application that combines network traffic monitoring, audio sonification, security event detection, device observation, dashboard visualization, and offline packet analysis. It brings together networking, programming, defensive security concepts, data analysis, and automated testing in a single portfolio project.
