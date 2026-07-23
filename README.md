# ARP Spoofing Detector Lab

A defensive Python project for learning about ARP spoofing and Man-in-the-Middle risk on local networks.

This repository intentionally does **not** include a working ARP poisoning script. Instead, it gives you:

- A passive ARP spoofing detector
- A local ARP/neighbor cache snapshot command
- A Scapy interface viewer
- An offline MitM simulation that explains the attack pattern without sending packets
- Basic defense notes and allowlist support

## Why This Version Is Defensive

ARP spoofing tools can be used to intercept other people's traffic. This project keeps the educational value while avoiding code that sends forged ARP responses or positions your machine as a Man-in-the-Middle.

Only monitor networks you own or are explicitly authorized to assess.

## Install

```powershell
pip install -r requirements.txt
```

On Windows, live packet capture usually requires:

- Administrator PowerShell
- Npcap installed

## Quick Tests

Show your current ARP/neighbor cache:

```powershell
python .\arp_spoofing_detector.py snapshot
```

Run the safe offline simulation:

```powershell
python .\arp_spoofing_detector.py simulate
```

Read the explanation and defensive notes:

```powershell
python .\arp_spoofing_detector.py explain
```

## Live Passive Monitoring

List capture interfaces:

```powershell
python .\arp_spoofing_detector.py interfaces
```

Monitor ARP traffic for 60 seconds:

```powershell
python .\arp_spoofing_detector.py monitor --duration 60 --confirm-authorized
```

Specify an interface and protect a known router mapping:

```powershell
python .\arp_spoofing_detector.py monitor --interface "Wi-Fi" --gateway 192.168.1.1 --gateway-mac aa:bb:cc:dd:ee:ff --duration 120 --confirm-authorized
```

Use an allowlist:

```powershell
python .\arp_spoofing_detector.py monitor --allowlist .\sample_data\allowlist.csv --duration 120 --confirm-authorized
```

## Allowlist Format

```csv
ip,mac,description
192.168.1.1,aa:bb:cc:dd:ee:ff,router
192.168.1.10,11:22:33:44:55:66,file server
```

## Detection Logic

The monitor alerts when:

- One IP address changes to a different MAC address
- A trusted allowlist entry is violated
- One MAC address appears to claim many IP addresses

These are strong indicators of ARP spoofing, duplicate IP conflicts, misconfigured network gear, or virtualization/bridging behavior that needs review.

## Output

Live monitoring writes reports into `reports/`:

- `arp_baseline_YYYYMMDD_HHMMSS.json`
- `arp_alerts_YYYYMMDD_HHMMSS.csv`

## Notes

This is an educational and defensive project. It does not decrypt traffic, bypass encryption, collect credentials, or alter traffic routing.
