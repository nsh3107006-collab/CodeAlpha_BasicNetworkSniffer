# Basic Network Sniffer

A beginner-friendly Python packet sniffer that captures network traffic with
Scapy and displays useful packet details:

- source and destination IP or MAC addresses
- source and destination ports for TCP/UDP
- protocol names such as TCP, UDP, ICMP, and ARP
- packet length and selected header fields
- optional raw payload output in hex and ASCII

> Use this only on networks and devices you own or have permission to inspect.

## Setup

```powershell
pip install -r requirements.txt
```

On Windows, install Npcap before sniffing live traffic:

https://npcap.com/#download

Packet capture usually requires elevated privileges. Run PowerShell as
Administrator on Windows, or use `sudo` on Linux/macOS.

## Usage

List available interfaces:

```powershell
python sniffer.py --list-interfaces
```

Capture 10 packets on the default interface:

```powershell
python sniffer.py
```

Capture 20 TCP packets:

```powershell
python sniffer.py --count 20 --filter "tcp"
```

Capture DNS traffic:

```powershell
python sniffer.py --filter "port 53"
```

Capture continuously until you press `Ctrl+C`:

```powershell
python sniffer.py --count 0
```

Capture on a specific interface:

```powershell
python sniffer.py --interface "Wi-Fi" --count 25
```

Show full Scapy packet decoding:

```powershell
python sniffer.py --verbose
```

## What To Look For

Each packet line follows this shape:

```text
[12:34:56.789] TCP  192.168.1.5:51544 -> 142.250.72.14:443  len=66
```

That means a TCP packet moved from local IP `192.168.1.5` and port `51544` to
remote IP `142.250.72.14` and port `443`. Port `443` usually means HTTPS.

Common protocols:

- `TCP`: reliable connection-based traffic, used by HTTPS, SSH, many apps
- `UDP`: connectionless traffic, used by DNS, streaming, games, VoIP
- `ICMP`: diagnostic traffic, used by tools like `ping`
- `ARP`: local network address discovery

Payload output may be unreadable for encrypted traffic, which is normal. Modern
web traffic is usually encrypted, so you can often see where data goes but not
the private content inside it.
