# Packet-Sniffer-Traffic-Analyzer
Python-based packet sniffer and traffic analyzer with basic attack detection


## 📌 Project Overview
This project is a Python-based Packet Sniffer and Traffic Analyzer developed using the Scapy library. It captures live network packets and analyzes traffic to extract source and destination IP addresses, protocol details, ports, and payload data. The tool also performs basic attack detection, making it a simplified version of Wireshark with intrusion detection features.

This project is part of Week 1 cybersecurity tasks and focuses on network monitoring and SOC fundamentals.

---

## 🎯 Objectives
- Capture live network traffic
- Analyze TCP and UDP packets
- Display source/destination IPs and ports
- Inspect packet payloads
- Detect basic network attacks
- Understand intrusion detection concepts

---

## 🔍 Features
- Live packet capture
- Protocol identification (TCP / UDP)
- Source and destination IP tracking
- Port analysis
- Payload inspection
- Port scan detection
- Brute force attack detection
- Suspicious payload keyword detection

---

## 🚨 Attack Detection
### 1. Port Scan Detection
Detects when a single IP connects to multiple ports within a short time.

### 2. Brute Force Detection
Detects repeated connection attempts to the same service/port.

### 3. Suspicious Payload Detection
Scans payloads for keywords such as:
`admin`, `password`, `login`, `cmd`, `shell`

---

## 🛠 Technologies Used
- **Language:** Python 3
- **Library:** Scapy
- **OS:** Kali Linux

---

## ⚙️ Installation & Setup

### Install Python
```bash
sudo apt update
sudo apt install python3 python3-pip -y
