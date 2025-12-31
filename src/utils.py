from datetime import datetime
from colorama import Fore, Style
from config import alerts


def print_banner():
    banner = f"""
{Fore.CYAN}{Style.BRIGHT}
╔═══════════════════════════════════════════════════════════════════════╗
║                                                                       ║
║        PACKET SNIFFER WITH INTRUSION DETECTION SYSTEM                 ║
║                          WINDOWS VERSION                              ║
║                                                                       ║
║        Real-time Network Traffic Analysis & Security Monitoring       ║
║                                                                       ║
╚═══════════════════════════════════════════════════════════════════════╝
{Style.RESET_ALL}
    """
    print(banner)


def get_timestamp():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def log_alert(alert_type, message, severity="WARNING"):
    timestamp = get_timestamp()
    alert_entry = {
        "timestamp": timestamp,
        "type": alert_type,
        "message": message,
        "severity": severity,
    }
    alerts.append(alert_entry)

    if severity == "CRITICAL":
        color = Fore.RED
    elif severity == "WARNING":
        color = Fore.YELLOW
    else:
        color = Fore.BLUE

    print(
        f"\n{color}{Style.BRIGHT}[{severity}] {timestamp} - {alert_type}{Style.RESET_ALL}"
    )
    print(f"{color}└─> {message}{Style.RESET_ALL}\n")


def get_service_name(port):
    services = {
        20: "FTP-DATA",
        21: "FTP",
        22: "SSH",
        23: "TELNET",
        25: "SMTP",
        53: "DNS",
        80: "HTTP",
        110: "POP3",
        143: "IMAP",
        443: "HTTPS",
        445: "SMB",
        3306: "MySQL",
        3389: "RDP",
        5432: "PostgreSQL",
        8080: "HTTP-ALT",
    }
    return services.get(port, "Unknown")


def format_payload(payload, max_bytes=64):
    if not payload:
        return "No payload data"

    display_bytes = bytes(payload)[:max_bytes]
    hex_str = " ".join(f"{byte:02x}" for byte in display_bytes)
    ascii_str = "".join(
        chr(byte) if 32 <= byte <= 126 else "." for byte in display_bytes
    )

    result = f"Hex: {hex_str}\n"
    result += f"    ASCII: {ascii_str}"

    if len(payload) > max_bytes:
        result += f"\n    ... ({len(payload) - max_bytes} more bytes)"

    return result
