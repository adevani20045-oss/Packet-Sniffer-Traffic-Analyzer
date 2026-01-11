from scapy.all import sniff, IP, TCP, UDP, Raw
from collections import defaultdict
import time

# Track connection attempts
port_scan_tracker = defaultdict(set)
brute_force_tracker = defaultdict(int)

# Suspicious keywords
suspicious_keywords = ["admin", "password", "login", "cmd", "shell"]

def detect_attacks(packet):
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        # TCP Detection
        if TCP in packet:
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport

            # Port scan detection
            port_scan_tracker[src_ip].add(dst_port)
            if len(port_scan_tracker[src_ip]) > 10:
                print(f"?? POSSIBLE PORT SCAN from {src_ip}")

            # Brute-force detection
            brute_force_tracker[(src_ip, dst_port)] += 1
            if brute_force_tracker[(src_ip, dst_port)] > 15:
                print(f"?? POSSIBLE BRUTE FORCE from {src_ip} on port {dst_port}")

        # Payload inspection
        if Raw in packet:
            payload = packet[Raw].load.decode(errors="ignore").lower()
            for keyword in suspicious_keywords:
                if keyword in payload:
                    print(f"?? SUSPICIOUS PAYLOAD detected from {src_ip} ? {keyword}")

def packet_callback(packet):
    if IP in packet:
        proto = "OTHER"

        if TCP in packet:
            proto = "TCP"
        elif UDP in packet:
            proto = "UDP"

        print("\n?? Packet Captured")
        print(f"Source IP      : {packet[IP].src}")
        print(f"Destination IP : {packet[IP].dst}")
        print(f"Protocol       : {proto}")

        if TCP in packet:
            print(f"Source Port    : {packet[TCP].sport}")
            print(f"Destination Port: {packet[TCP].dport}")

        if UDP in packet:
            print(f"Source Port    : {packet[UDP].sport}")
            print(f"Destination Port: {packet[UDP].dport}")

        if Raw in packet:
            print(f"Payload        : {packet[Raw].load[:50]}")

        detect_attacks(packet)

print("?? Starting Packet Sniffer... (Press CTRL+C to stop)")
sniff(prn=packet_callback, store=False)
