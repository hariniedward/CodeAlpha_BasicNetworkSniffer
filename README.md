# CodeAlpha_BasicNetworkSniffer

CodeAlpha Cyber Security Internship, Task 1.
Author: Harini E

A Python network sniffer built with Scapy. It captures live packets and shows:

- Source and destination IP addresses
- Protocol (TCP, UDP, ICMP, DNS, ARP)
- Ports and TCP flags
- A safe preview of the payload
- A log file (`sniffer_log.txt`) and a summary at the end

## Requirements

- Python 3.9+
- Scapy: `pip install scapy`
- Windows only: Npcap from https://npcap.com (tick "WinPcap API-compatible mode")

## Usage

Run the terminal as Administrator (Windows) or use `sudo` (Linux).

```
python sniffer.py --list
python sniffer.py -c 20
python sniffer.py -f "tcp"
python sniffer.py -f "udp port 53" -c 10
python sniffer.py -i "<interface name>"
```

## What I learned

- How packets are layered (Ethernet, IP, TCP/UDP, payload)
- How TCP flags show connection setup (SYN, SYN-ACK, ACK)
- Why unencrypted protocols leak data and HTTPS does not

## Ethical use

Use only on networks and devices you own or have permission to monitor.
