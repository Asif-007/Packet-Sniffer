import time
from collections import defaultdict
from colorama import Fore, Style

import config
from utils import get_timestamp, get_service_name


def display_statistics():
    while config.running:
        time.sleep(10)

        if not config.running:
            break

        runtime = time.time() - config.start_time
        stats = config.packet_stats

        print(f"\n\n{Fore.CYAN}{Style.BRIGHT}{'='*80}{Style.RESET_ALL}")
        print(
            f"{Fore.CYAN}{Style.BRIGHT}NETWORK STATISTICS - Runtime: {runtime:.1f} seconds{Style.RESET_ALL}"
        )
        print(f"{Fore.CYAN}{Style.BRIGHT}{'='*80}{Style.RESET_ALL}\n")

        print(f"{Style.BRIGHT}Packet Statistics:{Style.RESET_ALL}")
        total = max(stats["total_packets"], 1)
        print(f"  Total Packets       : {stats['total_packets']}")
        print(
            f"  TCP Packets         : {stats['tcp_packets']} ({stats['tcp_packets']/total*100:.1f}%)"
        )
        print(
            f"  UDP Packets         : {stats['udp_packets']} ({stats['udp_packets']/total*100:.1f}%)"
        )
        print(
            f"  ICMP Packets        : {stats['icmp_packets']} ({stats['icmp_packets']/total*100:.1f}%)"
        )
        print(f"  Other Packets       : {stats['other_packets']}")
        print(f"  Malformed Packets   : {stats['malformed_packets']}")
        print(
            f"  Total Bytes         : {stats['total_bytes']:,} bytes ({stats['total_bytes']/1024:.2f} KB)"
        )

        packets_per_sec = stats["total_packets"] / max(runtime, 1)
        bytes_per_sec = stats["total_bytes"] / max(runtime, 1)

        print(f"\n{Style.BRIGHT}Traffic Rate:{Style.RESET_ALL}")
        print(f"  Packets/sec         : {packets_per_sec:.2f}")
        print(
            f"  Bytes/sec           : {bytes_per_sec:.2f} ({bytes_per_sec/1024:.2f} KB/s)"
        )

        print(f"\n{Style.BRIGHT}Error & Flow Control:{Style.RESET_ALL}")
        print(f"  Retransmissions     : {stats['retransmissions']}")
        tcp_count = max(stats["tcp_packets"], 1)
        print(
            f"  Retrans. Rate       : {stats['retransmissions']/tcp_count*100:.2f}% of TCP packets"
        )

        if config.traffic_tracker["source_ips"]:
            print(f"\n{Style.BRIGHT}Top 5 Source IPs:{Style.RESET_ALL}")
            sorted_ips = sorted(
                config.traffic_tracker["source_ips"].items(),
                key=lambda x: x[1],
                reverse=True,
            )[:5]
            for ip, count in sorted_ips:
                print(f"  {ip:15s} : {count} packets ({count/total*100:.1f}%)")

        if config.traffic_tracker["dest_ports"]:
            print(f"\n{Style.BRIGHT}Top 5 Destination Ports:{Style.RESET_ALL}")
            sorted_ports = sorted(
                config.traffic_tracker["dest_ports"].items(),
                key=lambda x: x[1],
                reverse=True,
            )[:5]
            for port, count in sorted_ports:
                service = get_service_name(port)
                print(f"  Port {port:5d} ({service:10s}) : {count} packets")

        if config.alerts:
            print(f"\n{Style.BRIGHT}{Fore.RED}Security Alerts:{Style.RESET_ALL}")
            alert_types = defaultdict(int)
            for alert in config.alerts:
                alert_types[alert["type"]] += 1

            for alert_type, count in alert_types.items():
                print(f"  {alert_type:20s} : {count} alerts")

        print(f"\n{Fore.CYAN}{Style.BRIGHT}{'='*80}{Style.RESET_ALL}\n")


def print_final_report():
    runtime = time.time() - config.start_time
    stats = config.packet_stats

    print(f"\n\n{Fore.MAGENTA}{Style.BRIGHT}{'='*80}{Style.RESET_ALL}")
    print(
        f"{Fore.MAGENTA}{Style.BRIGHT}FINAL REPORT - PACKET SNIFFER WITH INTRUSION DETECTION{Style.RESET_ALL}"
    )
    print(f"{Fore.MAGENTA}{Style.BRIGHT}{'='*80}{Style.RESET_ALL}\n")

    print(f"{Style.BRIGHT}Session Information:{Style.RESET_ALL}")
    print(f"  Duration            : {runtime:.2f} seconds ({runtime/60:.2f} minutes)")
    print(
        f"  Start Time          : {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(config.start_time))}"
    )
    print(f"  End Time            : {get_timestamp()}")

    print(f"\n{Style.BRIGHT}Packet Summary:{Style.RESET_ALL}")
    print(f"  Total Packets       : {stats['total_packets']:,}")
    print(f"  TCP Packets         : {stats['tcp_packets']:,}")
    print(f"  UDP Packets         : {stats['udp_packets']:,}")
    print(f"  ICMP Packets        : {stats['icmp_packets']:,}")
    print(f"  Other Packets       : {stats['other_packets']:,}")
    print(f"  Malformed Packets   : {stats['malformed_packets']:,}")
    print(
        f"  Total Data          : {stats['total_bytes']:,} bytes ({stats['total_bytes']/1024/1024:.2f} MB)"
    )

    print(f"\n{Style.BRIGHT}Performance Metrics:{Style.RESET_ALL}")
    print(f"  Avg Packets/sec     : {stats['total_packets']/max(runtime,1):.2f}")
    print(
        f"  Avg Throughput      : {stats['total_bytes']/max(runtime,1)/1024:.2f} KB/s"
    )

    print(f"\n{Style.BRIGHT}Reliability Analysis:{Style.RESET_ALL}")
    print(f"  TCP Retransmissions : {stats['retransmissions']:,}")
    if stats["tcp_packets"] > 0:
        retrans_rate = (stats["retransmissions"] / stats["tcp_packets"]) * 100
        print(f"  Retransmission Rate : {retrans_rate:.2f}%")

        if retrans_rate < 1:
            print(f"  {Fore.GREEN}Network Quality: EXCELLENT{Style.RESET_ALL}")
        elif retrans_rate < 3:
            print(f"  {Fore.GREEN}Network Quality: GOOD{Style.RESET_ALL}")
        elif retrans_rate < 5:
            print(
                f"  {Fore.YELLOW}Network Quality: FAIR (some congestion){Style.RESET_ALL}"
            )
        else:
            print(
                f"  {Fore.RED}Network Quality: POOR (high packet loss/congestion){Style.RESET_ALL}"
            )

    print(f"\n{Style.BRIGHT}Security Analysis:{Style.RESET_ALL}")
    if config.alerts:
        print(f"  Total Alerts        : {len(config.alerts)}")

        severity_count = defaultdict(int)
        for alert in config.alerts:
            severity_count[alert["severity"]] += 1

        for severity, count in severity_count.items():
            if severity == "CRITICAL":
                color = Fore.RED
            elif severity == "WARNING":
                color = Fore.YELLOW
            else:
                color = Fore.BLUE
            print(f"  {color}{severity:15s} : {count}{Style.RESET_ALL}")

        print(f"\n{Style.BRIGHT}Recent Security Alerts (Last 10):{Style.RESET_ALL}")
        for alert in config.alerts[-10:]:
            severity_color = (
                Fore.RED if alert["severity"] == "CRITICAL" else Fore.YELLOW
            )
            print(
                f"  {severity_color}[{alert['timestamp']}] {alert['type']}{Style.RESET_ALL}"
            )
            print(f"    └─> {alert['message']}")
    else:
        print(f"  {Fore.GREEN}No security threats detected ✓{Style.RESET_ALL}")

    if config.traffic_tracker["source_ips"]:
        print(f"\n{Style.BRIGHT}Top 10 Source IP Addresses:{Style.RESET_ALL}")
        sorted_ips = sorted(
            config.traffic_tracker["source_ips"].items(),
            key=lambda x: x[1],
            reverse=True,
        )[:10]
        for i, (ip, count) in enumerate(sorted_ips, 1):
            percentage = (
                (count / stats["total_packets"]) * 100 if stats["total_packets"] else 0
            )
            print(f"  {i:2d}. {ip:15s} : {count:6d} packets ({percentage:5.2f}%)")

    if config.traffic_tracker["dest_ports"]:
        print(f"\n{Style.BRIGHT}Top 10 Destination Ports:{Style.RESET_ALL}")
        sorted_ports = sorted(
            config.traffic_tracker["dest_ports"].items(),
            key=lambda x: x[1],
            reverse=True,
        )[:10]
        for i, (port, count) in enumerate(sorted_ports, 1):
            service = get_service_name(port)
            percentage = (
                (count / stats["total_packets"]) * 100 if stats["total_packets"] else 0
            )
            print(
                f"  {i:2d}. Port {port:5d} ({service:10s}) : {count:6d} packets ({percentage:5.2f}%)"
            )

    print(f"\n{Fore.MAGENTA}{Style.BRIGHT}{'='*80}{Style.RESET_ALL}")
    print(
        f"{Fore.GREEN}{Style.BRIGHT}Thank you for using Packet Sniffer with Intrusion Detection!{Style.RESET_ALL}"
    )
    print(f"{Fore.MAGENTA}{Style.BRIGHT}{'='*80}{Style.RESET_ALL}\n")
