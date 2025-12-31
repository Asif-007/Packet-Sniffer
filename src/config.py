from collections import defaultdict, deque
import time

DISPLAY_CONFIG = {
    "show_all_packets": False,
    "packet_delay": 1,
    "show_payload": True,
    "max_packets_display": 50,
    "compact_mode": False,
}

THRESHOLDS = {
    "syn_flood": 100,
    "icmp_flood": 50,
    "udp_flood": 80,
    "port_scan": 20,
    "packet_rate": 1000,
}

packet_stats = {
    "total_packets": 0,
    "tcp_packets": 0,
    "udp_packets": 0,
    "icmp_packets": 0,
    "other_packets": 0,
    "total_bytes": 0,
    "retransmissions": 0,
    "malformed_packets": 0,
}

traffic_tracker = {
    "syn_packets": defaultdict(lambda: deque(maxlen=100)),
    "icmp_packets": deque(maxlen=100),
    "udp_packets": deque(maxlen=100),
    "port_scans": defaultdict(set),
    "tcp_connections": defaultdict(set),
    "source_ips": defaultdict(int),
    "dest_ports": defaultdict(int),
}

alerts = []
start_time = time.time()
running = True
