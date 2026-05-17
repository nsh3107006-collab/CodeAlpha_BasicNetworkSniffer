"""
Basic Network Sniffer

Captures packets with Scapy and prints useful protocol details:
source/destination addresses, ports, protocol names, packet size, and payload.

Run as Administrator/root for live packet capture.
"""

from __future__ import annotations

import argparse
import datetime as dt
import textwrap
from typing import Any

try:
    from scapy.all import ARP, ICMP, IP, TCP, UDP, Ether, Raw, conf, sniff
except ImportError as exc:  # pragma: no cover - only hit when dependency missing
    raise SystemExit(
        "Scapy is not installed. Install it with:\n\n"
        "  pip install -r requirements.txt\n\n"
        "On Windows, install Npcap too: https://npcap.com/#download"
    ) from exc


PROTOCOL_NAMES = {
    1: "ICMP",
    6: "TCP",
    17: "UDP",
}


def protocol_name(packet: Any) -> str:
    """Return a readable protocol name for a Scapy packet."""
    if packet.haslayer(TCP):
        return "TCP"
    if packet.haslayer(UDP):
        return "UDP"
    if packet.haslayer(ICMP):
        return "ICMP"
    if packet.haslayer(ARP):
        return "ARP"
    if packet.haslayer(IP):
        return PROTOCOL_NAMES.get(int(packet[IP].proto), f"IP proto {packet[IP].proto}")
    return packet.name


def endpoint_summary(packet: Any) -> tuple[str, str, str, str]:
    """Extract source/destination addresses and ports when present."""
    src = dst = src_port = dst_port = "-"

    if packet.haslayer(IP):
        src = packet[IP].src
        dst = packet[IP].dst
    elif packet.haslayer(ARP):
        src = packet[ARP].psrc
        dst = packet[ARP].pdst
    elif packet.haslayer(Ether):
        src = packet[Ether].src
        dst = packet[Ether].dst

    if packet.haslayer(TCP):
        src_port = str(packet[TCP].sport)
        dst_port = str(packet[TCP].dport)
    elif packet.haslayer(UDP):
        src_port = str(packet[UDP].sport)
        dst_port = str(packet[UDP].dport)

    return src, dst, src_port, dst_port


def format_payload(packet: Any, max_bytes: int) -> str:
    """Return a compact hex and ASCII view of the payload."""
    if max_bytes <= 0 or not packet.haslayer(Raw):
        return ""

    payload = bytes(packet[Raw].load[:max_bytes])
    if not payload:
        return ""

    hex_view = " ".join(f"{byte:02x}" for byte in payload)
    ascii_view = "".join(chr(byte) if 32 <= byte <= 126 else "." for byte in payload)

    wrapped_hex = textwrap.fill(hex_view, width=80, subsequent_indent="    ")
    wrapped_ascii = textwrap.fill(ascii_view, width=80, subsequent_indent="    ")
    return f"  Payload hex   : {wrapped_hex}\n  Payload ascii : {wrapped_ascii}"


def print_packet(packet: Any, max_payload: int, verbose: bool) -> None:
    """Pretty-print the parts of a packet beginners usually inspect first."""
    timestamp = dt.datetime.fromtimestamp(float(packet.time)).strftime("%H:%M:%S.%f")[:-3]
    src, dst, src_port, dst_port = endpoint_summary(packet)
    proto = protocol_name(packet)

    print(f"\n[{timestamp}] {proto}  {src}:{src_port} -> {dst}:{dst_port}  len={len(packet)}")

    if packet.haslayer(Ether):
        print(f"  Ethernet      : {packet[Ether].src} -> {packet[Ether].dst}")

    if packet.haslayer(IP):
        ip = packet[IP]
        print(f"  IP            : ttl={ip.ttl} id={ip.id} flags={ip.flags} proto={ip.proto}")

    if packet.haslayer(TCP):
        tcp = packet[TCP]
        print(f"  TCP           : flags={tcp.flags} seq={tcp.seq} ack={tcp.ack} window={tcp.window}")
    elif packet.haslayer(UDP):
        udp = packet[UDP]
        print(f"  UDP           : length={udp.len}")
    elif packet.haslayer(ICMP):
        icmp = packet[ICMP]
        print(f"  ICMP          : type={icmp.type} code={icmp.code}")
    elif packet.haslayer(ARP):
        arp = packet[ARP]
        print(f"  ARP           : op={arp.op} hwsrc={arp.hwsrc} hwdst={arp.hwdst}")

    payload = format_payload(packet, max_payload)
    if payload:
        print(payload)

    if verbose:
        print("  Layer summary :")
        packet.show()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Capture and inspect network packets with Scapy.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument(
        "-i",
        "--interface",
        help="Network interface to sniff on. Omit to use Scapy's default interface.",
    )
    parser.add_argument(
        "-c",
        "--count",
        type=int,
        default=10,
        help="Number of packets to capture. Use 0 to run until interrupted.",
    )
    parser.add_argument(
        "-f",
        "--filter",
        default="",
        help='Optional BPF filter, for example "tcp", "udp", "icmp", or "port 53".',
    )
    parser.add_argument(
        "-p",
        "--payload-bytes",
        type=int,
        default=48,
        help="Maximum raw payload bytes to display per packet.",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Show Scapy's full decoded packet details.",
    )
    parser.add_argument(
        "--list-interfaces",
        action="store_true",
        help="Print interfaces known to Scapy and exit.",
    )
    return parser


def list_interfaces() -> None:
    print("Interfaces known to Scapy:\n")
    for iface in conf.ifaces.values():
        print(f"- {iface.name}")


def main() -> None:
    args = build_parser().parse_args()

    if args.list_interfaces:
        list_interfaces()
        return

    count = 0 if args.count < 0 else args.count
    capture_target = args.interface or str(conf.iface)
    packet_word = "packets" if count != 1 else "packet"
    limit = "until Ctrl+C" if count == 0 else f"{count} {packet_word}"

    print(f"Sniffing on {capture_target} for {limit}...")
    if args.filter:
        print(f"Using filter: {args.filter}")

    try:
        sniff(
            iface=args.interface,
            count=count,
            filter=args.filter or None,
            prn=lambda packet: print_packet(packet, args.payload_bytes, args.verbose),
            store=False,
        )
    except PermissionError:
        raise SystemExit("Permission denied. Re-run this script as Administrator/root.")
    except KeyboardInterrupt:
        print("\nCapture stopped.")


if __name__ == "__main__":
    main()
