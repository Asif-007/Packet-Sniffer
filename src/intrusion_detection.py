import time
from config import THRESHOLDS, traffic_tracker, packet_stats
from utils import log_alert


def detect_syn_flood(src_ip):
    current_time = time.time()
    traffic_tracker["syn_packets"][src_ip].append(current_time)

    recent_syns = [
        t for t in traffic_tracker["syn_packets"][src_ip] if current_time - t < 1
    ]

    if len(recent_syns) > THRESHOLDS["syn_flood"]:
        log_alert(
            "SYN FLOOD ATTACK",
            f"Source IP {src_ip} sent {len(recent_syns)} SYN packets in 1 second (threshold: {THRESHOLDS['syn_flood']})",
            "CRITICAL",
        )
        return True
    return False


def detect_icmp_flood():
    current_time = time.time()
    traffic_tracker["icmp_packets"].append(current_time)

    recent_icmp = [t for t in traffic_tracker["icmp_packets"] if current_time - t < 1]

    if len(recent_icmp) > THRESHOLDS["icmp_flood"]:
        log_alert(
            "ICMP FLOOD ATTACK",
            f"Detected {len(recent_icmp)} ICMP packets in 1 second (threshold: {THRESHOLDS['icmp_flood']})",
            "CRITICAL",
        )
        return True
    return False


def detect_udp_flood():
    current_time = time.time()
    traffic_tracker["udp_packets"].append(current_time)

    recent_udp = [t for t in traffic_tracker["udp_packets"] if current_time - t < 1]

    if len(recent_udp) > THRESHOLDS["udp_flood"]:
        log_alert(
            "UDP FLOOD ATTACK",
            f"Detected {len(recent_udp)} UDP packets in 1 second (threshold: {THRESHOLDS['udp_flood']})",
            "CRITICAL",
        )
        return True
    return False


def detect_port_scan(src_ip, dest_port):
    traffic_tracker["port_scans"][src_ip].add(dest_port)

    if len(traffic_tracker["port_scans"][src_ip]) > THRESHOLDS["port_scan"]:
        log_alert(
            "PORT SCAN DETECTED",
            f"Source IP {src_ip} accessed {len(traffic_tracker['port_scans'][src_ip])} different ports (threshold: {THRESHOLDS['port_scan']})",
            "WARNING",
        )
        traffic_tracker["port_scans"][src_ip].clear()
        return True
    return False


def detect_tcp_retransmission(src_ip, dest_ip, seq_num):
    connection_key = f"{src_ip}:{dest_ip}"

    if seq_num in traffic_tracker["tcp_connections"][connection_key]:
        packet_stats["retransmissions"] += 1
        log_alert(
            "TCP RETRANSMISSION",
            f"Retransmission detected: {src_ip} -> {dest_ip}, Seq: {seq_num}",
            "INFO",
        )
        return True
    else:
        traffic_tracker["tcp_connections"][connection_key].add(seq_num)

    return False
