import time
from colorama import Fore, Style
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.l2 import Ether

from config import DISPLAY_CONFIG, packet_stats, traffic_tracker
from utils import get_timestamp, get_service_name, format_payload
from intrusion_detection import (
    detect_syn_flood,
    detect_icmp_flood,
    detect_udp_flood,
    detect_port_scan,
    detect_tcp_retransmission,
)


def process_packet(packet):
    try:
        packet_stats["total_packets"] += 1
        packet_stats["total_bytes"] += len(packet)

        if packet_stats["total_packets"] > DISPLAY_CONFIG["max_packets_display"]:
            if IP in packet:
                if TCP in packet:
                    packet_stats["tcp_packets"] += 1
                elif UDP in packet:
                    packet_stats["udp_packets"] += 1
                elif ICMP in packet:
                    packet_stats["icmp_packets"] += 1
            return

        if not DISPLAY_CONFIG["show_all_packets"] and IP not in packet:
            packet_stats["other_packets"] += 1
            return

        if DISPLAY_CONFIG["packet_delay"] > 0:
            time.sleep(DISPLAY_CONFIG["packet_delay"])

        print(f"\n{Fore.MAGENTA}{Style.BRIGHT}{'='*80}{Style.RESET_ALL}")
        print(
            f"{Style.BRIGHT}Packet #{packet_stats['total_packets']} | Timestamp: {get_timestamp()}{Style.RESET_ALL}"
        )
        print(f"{Fore.MAGENTA}{Style.BRIGHT}{'='*80}{Style.RESET_ALL}")

        if Ether in packet and not DISPLAY_CONFIG["compact_mode"]:
            eth = packet[Ether]
            print(f"\n{Fore.BLUE}[ETHERNET FRAME - Layer 2]{Style.RESET_ALL}")
            print(f"  Source MAC      : {eth.src}")
            print(f"  Destination MAC : {eth.dst}")

            if eth.type == 0x0800:
                print(f"  Type            : IPv4 (0x0800)")
            elif eth.type == 0x86DD:
                print(f"  Type            : IPv6 (0x86dd)")
            elif eth.type == 0x0806:
                print(f"  Type            : ARP (0x0806)")
            else:
                print(f"  Type            : {eth.type} (0x{eth.type:04x})")

        if IP in packet:
            ip = packet[IP]
            print(f"\n{Fore.CYAN}[IPv4 HEADER - Layer 3]{Style.RESET_ALL}")
            print(f"  Source IP       : {ip.src}")
            print(f"  Destination IP  : {ip.dst}")

            if not DISPLAY_CONFIG["compact_mode"]:
                print(f"  Version         : {ip.version}")
                print(f"  Header Length   : {ip.ihl * 4} bytes")
                print(f"  TTL             : {ip.ttl}")

            print(f"  Protocol        : ", end="")

            if ip.proto == 6:
                print(f"{Fore.GREEN}TCP{Style.RESET_ALL}")
            elif ip.proto == 17:
                print(f"{Fore.GREEN}UDP{Style.RESET_ALL}")
            elif ip.proto == 1:
                print(f"{Fore.GREEN}ICMP{Style.RESET_ALL}")
            else:
                print(f"{ip.proto} (Other)")

            traffic_tracker["source_ips"][ip.src] += 1

            if TCP in packet:
                packet_stats["tcp_packets"] += 1
                tcp = packet[TCP]

                print(f"\n{Fore.GREEN}[TCP SEGMENT - Layer 4]{Style.RESET_ALL}")
                print(
                    f"  Source Port     : {tcp.sport} ({get_service_name(tcp.sport)})"
                )
                print(
                    f"  Dest Port       : {tcp.dport} ({get_service_name(tcp.dport)})"
                )
                print(f"  Sequence        : {tcp.seq}")
                print(f"  Acknowledgment  : {tcp.ack}")

                flags = []
                if tcp.flags.S:
                    flags.append(f"{Fore.YELLOW}SYN{Style.RESET_ALL}")
                if tcp.flags.A:
                    flags.append(f"{Fore.CYAN}ACK{Style.RESET_ALL}")
                if tcp.flags.F:
                    flags.append(f"{Fore.RED}FIN{Style.RESET_ALL}")
                if tcp.flags.R:
                    flags.append(f"{Fore.RED}RST{Style.RESET_ALL}")
                if tcp.flags.P:
                    flags.append(f"{Fore.YELLOW}PSH{Style.RESET_ALL}")
                if tcp.flags.U:
                    flags.append("URG")

                print(f"  Flags           : {' '.join(flags) if flags else 'None'}")

                traffic_tracker["dest_ports"][tcp.dport] += 1

                if tcp.flags.S and not tcp.flags.A:
                    detect_syn_flood(ip.src)

                detect_port_scan(ip.src, tcp.dport)
                detect_tcp_retransmission(ip.src, ip.dst, tcp.seq)

                if DISPLAY_CONFIG["show_payload"] and hasattr(packet[TCP], "load"):
                    payload = packet[TCP].load
                    print(
                        f"\n  {Fore.YELLOW}[TCP Payload - {len(payload)} bytes]{Style.RESET_ALL}"
                    )
                    print(f"    {format_payload(payload, max_bytes=32)}")

            elif UDP in packet:
                packet_stats["udp_packets"] += 1
                udp = packet[UDP]

                print(f"\n{Fore.GREEN}[UDP DATAGRAM - Layer 4]{Style.RESET_ALL}")
                print(
                    f"  Source Port     : {udp.sport} ({get_service_name(udp.sport)})"
                )
                print(
                    f"  Dest Port       : {udp.dport} ({get_service_name(udp.dport)})"
                )
                print(f"  Length          : {udp.len} bytes")

                traffic_tracker["dest_ports"][udp.dport] += 1

                detect_udp_flood()
                detect_port_scan(ip.src, udp.dport)

                if DISPLAY_CONFIG["show_payload"] and hasattr(packet[UDP], "load"):
                    payload = packet[UDP].load
                    print(
                        f"\n  {Fore.YELLOW}[UDP Payload - {len(payload)} bytes]{Style.RESET_ALL}"
                    )
                    print(f"    {format_payload(payload, max_bytes=32)}")

            elif ICMP in packet:
                packet_stats["icmp_packets"] += 1
                icmp = packet[ICMP]

                print(
                    f"\n{Fore.GREEN}[ICMP MESSAGE - Layer 3 Control]{Style.RESET_ALL}"
                )
                print(f"  Type            : {icmp.type} ", end="")

                if icmp.type == 0:
                    print(f"{Fore.CYAN}(Echo Reply - Pong){Style.RESET_ALL}")
                elif icmp.type == 8:
                    print(f"{Fore.YELLOW}(Echo Request - Ping){Style.RESET_ALL}")
                elif icmp.type == 3:
                    print(f"{Fore.RED}(Destination Unreachable){Style.RESET_ALL}")
                elif icmp.type == 11:
                    print(f"{Fore.YELLOW}(Time Exceeded){Style.RESET_ALL}")
                else:
                    print("(Other)")

                print(f"  Code            : {icmp.code}")

                detect_icmp_flood()

                if DISPLAY_CONFIG["show_payload"] and hasattr(packet[ICMP], "load"):
                    payload = packet[ICMP].load
                    print(
                        f"\n  {Fore.YELLOW}[ICMP Payload - {len(payload)} bytes]{Style.RESET_ALL}"
                    )
                    print(f"    {format_payload(payload, max_bytes=32)}")
            else:
                packet_stats["other_packets"] += 1
        else:
            packet_stats["other_packets"] += 1

        if packet_stats["total_packets"] == DISPLAY_CONFIG["max_packets_display"]:
            print(f"\n{Fore.YELLOW}{Style.BRIGHT}{'='*80}{Style.RESET_ALL}")
            print(
                f"{Fore.YELLOW}[*] Displayed first {DISPLAY_CONFIG['max_packets_display']} packets.{Style.RESET_ALL}"
            )
            print(
                f"{Fore.YELLOW}[*] Now counting silently. Statistics will continue updating every 10 seconds.{Style.RESET_ALL}"
            )
            print(
                f"{Fore.YELLOW}[*] Press Ctrl+C to see final report.{Style.RESET_ALL}"
            )
            print(f"{Fore.YELLOW}{Style.BRIGHT}{'='*80}{Style.RESET_ALL}\n")

    except Exception as e:
        packet_stats["malformed_packets"] += 1
        if packet_stats["total_packets"] <= DISPLAY_CONFIG["max_packets_display"]:
            print(f"{Fore.RED}[ERROR] Malformed packet: {str(e)}{Style.RESET_ALL}")
