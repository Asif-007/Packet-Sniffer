import sys
import threading
import time
import traceback

from colorama import Fore, Style, init
from scapy.all import sniff

import config
from utils import print_banner
from packet_processor import process_packet
from stats import display_statistics, print_final_report


init(autoreset=True)


def start_sniffer():
    try:
        print_banner()

        print(f"\n{Fore.GREEN}[*] Initializing Packet Sniffer...{Style.RESET_ALL}")
        print(f"{Fore.GREEN}[*] Starting packet capture...{Style.RESET_ALL}")
        print(
            f"{Fore.YELLOW}[!] Press Ctrl+C to stop and see final report{Style.RESET_ALL}\n"
        )

        stats_thread = threading.Thread(target=display_statistics, daemon=True)
        stats_thread.start()

        try:
            print(
                f"{Fore.GREEN}[*] Attempting Layer 2 capture (full packet details)...{Style.RESET_ALL}"
            )
            sniff(prn=process_packet, store=0)
        except RuntimeError as e:
            if "winpcap" in str(e).lower() or "npcap" in str(e).lower():
                print(
                    f"\n{Fore.YELLOW}[!] Layer 2 capture requires Npcap/WinPcap{Style.RESET_ALL}"
                )
                print(
                    f"{Fore.YELLOW}[*] Falling back to Layer 3 capture (IP layer only)...{Style.RESET_ALL}"
                )
                print(
                    f"{Fore.CYAN}[i] Note: Ethernet/MAC addresses won't be visible in Layer 3 mode{Style.RESET_ALL}\n"
                )

                sniff(prn=process_packet, store=0, filter="ip")
            else:
                raise

    except PermissionError:
        print(f"\n{Fore.RED}[ERROR] Permission denied!{Style.RESET_ALL}")
        print(
            f"{Fore.YELLOW}Please run this program as Administrator:{Style.RESET_ALL}"
        )
        print(
            f"{Fore.YELLOW}  1. Right-click on Command Prompt or PowerShell{Style.RESET_ALL}"
        )
        print(f"{Fore.YELLOW}  2. Select 'Run as administrator'{Style.RESET_ALL}")
        print(f"{Fore.YELLOW}  3. Navigate to your project folder{Style.RESET_ALL}")
        print(f"{Fore.YELLOW}  4. Run: python src/main.py{Style.RESET_ALL}\n")
        sys.exit(1)

    except KeyboardInterrupt:
        print(f"\n\n{Fore.YELLOW}[*] Packet capture stopped by user{Style.RESET_ALL}")
        config.running = False
        time.sleep(1)
        print_final_report()
        sys.exit(0)

    except Exception as e:
        print(f"\n{Fore.RED}[ERROR] An error occurred: {str(e)}{Style.RESET_ALL}")
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    print(
        f"\n{Style.BRIGHT}Packet Sniffer with Intrusion Detection System - Windows{Style.RESET_ALL}"
    )
    print(f"Team: 23071A0589, 23071A05A2, 23071A05C3, 23071A05D0\n")

    start_sniffer()
