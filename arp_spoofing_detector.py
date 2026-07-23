#######################################################################
# Author: Lehlohonolo Adolf Matobakele
# Email: lehlohonolo.matobakele@gov.ls
# Contacxt: 00266 62320704
#######################################################################

"""ARP spoofing detector and lab-safe MitM simulator.

This project is intentionally defensive. It monitors ARP traffic for signs
of poisoning and demonstrates the concept with an offline simulation. It does
not send forged ARP replies or position your machine as a Man-in-the-Middle.
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import platform
import re
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Iterable

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
except ImportError:  # pragma: no cover - keeps basic mode usable
    Console = None
    Panel = None
    Table = None


APP_NAME = "ARP Spoofing Detector Lab"
MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
WINDOWS_ARP_RE = re.compile(
    r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+"
    r"(?P<mac>[0-9a-fA-F-]{17})\s+"
    r"(?P<entry_type>\w+)"
)
LINUX_NEIGH_RE = re.compile(
    r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3}).*?\blladdr\s+"
    r"(?P<mac>[0-9a-fA-F:]{17})\s+"
    r"(?P<state>[A-Z_]+)"
)


@dataclass
class ArpEntry:
    """One IP-to-MAC relationship."""

    ip: str
    mac: str
    source: str
    first_seen: str
    last_seen: str
    notes: str = ""


@dataclass
class Alert:
    """One suspicious ARP observation."""

    timestamp: str
    severity: str
    alert_type: str
    ip: str
    old_mac: str
    new_mac: str
    source: str
    detail: str


def now_text() -> str:
    """Return a compact timestamp for logs."""

    return datetime.now().isoformat(timespec="seconds")


def print_message(message: str) -> None:
    """Print with Rich when available."""

    if Console:
        Console().print(message)
    else:
        print(message)


def normalize_mac(value: str | None) -> str | None:
    """Normalize MAC addresses to aa:bb:cc:dd:ee:ff format."""

    if not value:
        return None
    clean = value.strip().lower().replace("-", ":")
    if not MAC_RE.match(clean):
        return None
    return clean


def is_multicast_or_broadcast_mac(mac: str) -> bool:
    """Return true for broadcast or multicast MAC addresses."""

    if mac == "ff:ff:ff:ff:ff:ff":
        return True
    try:
        first_octet = int(mac.split(":", 1)[0], 16)
    except (IndexError, ValueError):
        return False
    return bool(first_octet & 1)


def validate_ip(value: str | None) -> str | None:
    """Return a valid IPv4 address string, or None."""

    if not value:
        return None
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    if address.version != 4:
        return None
    return str(address)


def load_allowlist(path: str | None) -> dict[str, str]:
    """Load trusted IP-to-MAC mappings from a CSV file."""

    if not path:
        return {}

    allowlist_path = Path(path).expanduser().resolve()
    if not allowlist_path.exists():
        raise FileNotFoundError(f"Allowlist file not found: {allowlist_path}")

    trusted: dict[str, str] = {}
    with allowlist_path.open("r", encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)
        for row in reader:
            ip = validate_ip(row.get("ip"))
            mac = normalize_mac(row.get("mac"))
            if ip and mac:
                trusted[ip] = mac
    return trusted


def parse_arp_output(text: str) -> list[ArpEntry]:
    """Parse Windows `arp -a` and Linux/macOS neighbor output."""

    entries: list[ArpEntry] = []
    timestamp = now_text()

    for line in text.splitlines():
        windows_match = WINDOWS_ARP_RE.search(line)
        linux_match = LINUX_NEIGH_RE.search(line)
        match = windows_match or linux_match
        if not match:
            continue

        ip = validate_ip(match.group("ip"))
        mac = normalize_mac(match.group("mac"))
        if not ip or not mac:
            continue

        source = "arp-cache"
        notes = ""
        if windows_match:
            notes = windows_match.group("entry_type")
        elif linux_match:
            notes = linux_match.group("state")

        entries.append(
            ArpEntry(
                ip=ip,
                mac=mac,
                source=source,
                first_seen=timestamp,
                last_seen=timestamp,
                notes=notes,
            )
        )

    return entries


def run_neighbor_command() -> tuple[str, str]:
    """Read the local ARP/neighbor cache using OS-native commands."""

    commands: list[list[str]]
    if platform.system().lower() == "windows":
        commands = [["arp", "-a"]]
    else:
        commands = [["ip", "neigh", "show"], ["arp", "-an"]]

    errors: list[str] = []
    for command in commands:
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            errors.append(f"{' '.join(command)}: {exc}")
            continue

        if completed.returncode == 0 and completed.stdout.strip():
            return " ".join(command), completed.stdout
        errors.append(f"{' '.join(command)} exited {completed.returncode}: {completed.stderr.strip()}")

    raise RuntimeError("Could not read neighbor cache. " + "; ".join(errors))


def display_entries(entries: Iterable[ArpEntry], title: str) -> None:
    """Display ARP entries in a table."""

    entries = list(entries)
    if Console and Table:
        table = Table(title=title)
        table.add_column("IP", style="cyan")
        table.add_column("MAC", style="green")
        table.add_column("Source", style="magenta")
        table.add_column("Last Seen")
        table.add_column("Notes")
        for entry in entries:
            table.add_row(entry.ip, entry.mac, entry.source, entry.last_seen, entry.notes)
        Console().print(table)
        return

    print(title)
    print("-" * len(title))
    for entry in entries:
        print(f"{entry.ip:15} {entry.mac:17} {entry.source:12} {entry.last_seen} {entry.notes}")


def display_alert(alert: Alert) -> None:
    """Display one alert."""

    message = (
        f"{alert.timestamp} ({alert.severity.upper()}) {alert.alert_type}\n"
        f"IP: {alert.ip}\n"
        f"Old MAC: {alert.old_mac or '-'}\n"
        f"New MAC: {alert.new_mac or '-'}\n"
        f"Detail: {alert.detail}"
    )

    if Console and Panel:
        style = "red" if alert.severity == "high" else "yellow"
        Console().print(Panel(message, title="ARP Alert", border_style=style))
    else:
        print("\n" + message + "\n")


def save_json(path: Path, data: object) -> None:
    """Write JSON output."""

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def save_alerts_csv(path: Path, alerts: list[Alert]) -> None:
    """Write alerts to a CSV file."""

    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=["timestamp", "severity", "alert_type", "ip", "old_mac", "new_mac", "source", "detail"],
        )
        writer.writeheader()
        for alert in alerts:
            writer.writerow(asdict(alert))


def detect_change(
    ip: str,
    mac: str,
    source: str,
    entries: dict[str, ArpEntry],
    trusted: dict[str, str],
) -> list[Alert]:
    """Detect suspicious changes for one ARP observation."""

    timestamp = now_text()
    alerts: list[Alert] = []

    expected_mac = trusted.get(ip)
    if expected_mac and expected_mac != mac:
        alerts.append(
            Alert(
                timestamp=timestamp,
                severity="high",
                alert_type="allowlist-mismatch",
                ip=ip,
                old_mac=expected_mac,
                new_mac=mac,
                source=source,
                detail="This IP is mapped to a MAC that does not match the trusted allowlist.",
            )
        )

    old_entry = entries.get(ip)
    if old_entry and old_entry.mac != mac:
        alerts.append(
            Alert(
                timestamp=timestamp,
                severity="high",
                alert_type="ip-mac-changed",
                ip=ip,
                old_mac=old_entry.mac,
                new_mac=mac,
                source=source,
                detail="The same IP address was observed using a different MAC address.",
            )
        )

    if old_entry:
        old_entry.mac = mac
        old_entry.last_seen = timestamp
        old_entry.source = source
    else:
        entries[ip] = ArpEntry(
            ip=ip,
            mac=mac,
            source=source,
            first_seen=timestamp,
            last_seen=timestamp,
        )

    return alerts


def detect_mac_claiming_many_ips(
    entries: dict[str, ArpEntry],
    max_ips_per_mac: int,
    source: str,
) -> list[Alert]:
    """Detect one MAC address claiming many IPs, a common ARP spoofing sign."""

    timestamp = now_text()
    mac_to_ips: dict[str, list[str]] = {}
    for entry in entries.values():
        if is_multicast_or_broadcast_mac(entry.mac):
            continue
        mac_to_ips.setdefault(entry.mac, []).append(entry.ip)

    alerts: list[Alert] = []
    for mac, ips in mac_to_ips.items():
        if len(ips) <= max_ips_per_mac:
            continue
        alerts.append(
            Alert(
                timestamp=timestamp,
                severity="medium",
                alert_type="one-mac-many-ips",
                ip=", ".join(sorted(ips)),
                old_mac="",
                new_mac=mac,
                source=source,
                detail=f"One MAC address is currently associated with {len(ips)} IP addresses.",
            )
        )
    return alerts


def require_authorization(confirmed: bool) -> bool:
    """Require explicit confirmation before live network monitoring."""

    if confirmed:
        return True

    print_message(
        "[yellow]Live monitoring should only be used on networks you own or are authorized to assess.[/yellow]"
        if Console
        else "Live monitoring should only be used on networks you own or are authorized to assess."
    )
    print("Run again with --confirm-authorized after confirming authorization.")
    return False


def snapshot_command(args: argparse.Namespace) -> int:
    """Display the current ARP/neighbor cache."""

    try:
        command, output = run_neighbor_command()
    except RuntimeError as exc:
        print_message(str(exc))
        return 1

    entries = parse_arp_output(output)
    display_entries(entries, f"Current ARP / Neighbor Cache ({command})")

    if args.json:
        save_json(Path(args.json).expanduser().resolve(), [asdict(entry) for entry in entries])
        print_message(f"Saved JSON snapshot to {args.json}")

    return 0


def interfaces_command(args: argparse.Namespace) -> int:
    """List Scapy capture interfaces."""

    try:
        from scapy.all import get_if_list
    except ImportError:
        print_message("Scapy is not installed. Run: pip install -r requirements.txt")
        return 1

    interfaces = get_if_list()
    if Console and Table:
        table = Table(title="Scapy Interfaces")
        table.add_column("#", justify="right")
        table.add_column("Interface")
        for index, interface in enumerate(interfaces, start=1):
            table.add_row(str(index), str(interface))
        Console().print(table)
    else:
        for index, interface in enumerate(interfaces, start=1):
            print(f"{index}. {interface}")
    return 0


def monitor_command(args: argparse.Namespace) -> int:
    """Passively monitor ARP packets and alert on suspicious behavior."""

    if not require_authorization(args.confirm_authorized):
        return 2

    try:
        from scapy.all import ARP, sniff
    except ImportError:
        print_message("Scapy is not installed. Run: pip install -r requirements.txt")
        return 1

    try:
        trusted = load_allowlist(args.allowlist)
    except FileNotFoundError as exc:
        print_message(str(exc))
        return 2

    entries: dict[str, ArpEntry] = {}
    alerts: list[Alert] = []

    # Seed the baseline from the local ARP cache so the monitor can notice
    # later changes rather than starting empty.
    try:
        _, output = run_neighbor_command()
        for entry in parse_arp_output(output):
            entries[entry.ip] = entry
    except RuntimeError:
        pass

    if args.gateway:
        gateway_ip = validate_ip(args.gateway)
        if not gateway_ip:
            print_message(f"Invalid gateway IP: {args.gateway}")
            return 2
    else:
        gateway_ip = None

    if gateway_ip and args.gateway_mac:
        gateway_mac = normalize_mac(args.gateway_mac)
        if not gateway_mac:
            print_message(f"Invalid gateway MAC: {args.gateway_mac}")
            return 2
        trusted[gateway_ip] = gateway_mac

    started = time.time()
    print_message(
        f"Monitoring ARP traffic for {args.duration} seconds. Press Ctrl+C to stop early."
        if args.duration
        else "Monitoring ARP traffic. Press Ctrl+C to stop."
    )

    def handle_packet(packet) -> None:  # type: ignore[no-untyped-def]
        if not packet.haslayer(ARP):
            return

        arp = packet[ARP]
        ip = validate_ip(str(arp.psrc))
        mac = normalize_mac(str(arp.hwsrc))
        if not ip or not mac:
            return

        source = "arp-reply" if int(arp.op) == 2 else "arp-request"
        new_alerts = detect_change(ip, mac, source, entries, trusted)
        new_alerts.extend(detect_mac_claiming_many_ips(entries, args.max_ips_per_mac, source))

        for alert in new_alerts:
            alerts.append(alert)
            display_alert(alert)

    try:
        sniff(
            filter="arp",
            prn=handle_packet,
            timeout=args.duration if args.duration > 0 else None,
            iface=args.interface,
            store=False,
        )
    except PermissionError:
        print_message("Permission denied. Try running PowerShell as Administrator.")
        return 1
    except OSError as exc:
        print_message(f"Capture failed: {exc}")
        return 1
    except KeyboardInterrupt:
        print_message("Stopped by user.")

    elapsed = int(time.time() - started)
    print_message(f"Monitoring finished after {elapsed} seconds. Alerts: {len(alerts)}")

    report_dir = Path(args.output_dir).expanduser().resolve()
    report_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    save_json(report_dir / f"arp_baseline_{timestamp}.json", [asdict(entry) for entry in entries.values()])
    save_alerts_csv(report_dir / f"arp_alerts_{timestamp}.csv", alerts)
    print_message(f"Reports saved to {report_dir}")
    return 0


def simulate_command(args: argparse.Namespace) -> int:
    """Demonstrate ARP spoofing behavior without touching the network."""

    victim_ip = args.victim_ip
    victim_mac = normalize_mac(args.victim_mac) or "aa:aa:aa:aa:aa:aa"
    gateway_ip = args.gateway_ip
    gateway_mac = normalize_mac(args.gateway_mac) or "bb:bb:bb:bb:bb:bb"
    attacker_mac = normalize_mac(args.attacker_mac) or "cc:cc:cc:cc:cc:cc"

    normal_entries = {
        victim_ip: ArpEntry(victim_ip, victim_mac, "simulation", now_text(), now_text(), "victim"),
        gateway_ip: ArpEntry(gateway_ip, gateway_mac, "simulation", now_text(), now_text(), "router"),
    }

    poisoned_entries = {
        victim_ip: ArpEntry(victim_ip, attacker_mac, "simulation", now_text(), now_text(), "attacker claims victim IP"),
        gateway_ip: ArpEntry(gateway_ip, attacker_mac, "simulation", now_text(), now_text(), "attacker claims router IP"),
    }

    print_message("[bold]Normal ARP view[/bold]" if Console else "Normal ARP view")
    display_entries(normal_entries.values(), "Normal LAN Mapping")
    print_message("[bold]Suspicious ARP view[/bold]" if Console else "Suspicious ARP view")
    display_entries(poisoned_entries.values(), "Poisoned Mapping Example")

    alerts: list[Alert] = []
    observed = dict(normal_entries)
    for entry in poisoned_entries.values():
        alerts.extend(detect_change(entry.ip, entry.mac, entry.source, observed, {}))
    alerts.extend(detect_mac_claiming_many_ips(observed, max_ips_per_mac=1, source="simulation"))

    for alert in alerts:
        display_alert(alert)

    print_message(
        "Simulation complete. These alerts are generated from fake data only; no packets were sent."
    )
    return 0


def explain_command(args: argparse.Namespace) -> int:
    """Explain ARP spoofing and defensive steps."""

    text = """
ARP is used by devices on a local network to map IP addresses to MAC addresses.
It does not have strong built-in authentication, so a malicious device can lie
about which MAC address owns an IP address. In a MitM scenario, an attacker
claims to be the router to the victim and claims to be the victim to the router.

Detection ideas used by this tool:
- Alert when one IP address suddenly maps to a different MAC address.
- Alert when the router IP is seen with an unexpected MAC address.
- Alert when one MAC address appears to claim many IP addresses.
- Compare important devices against an allowlist.

Defensive controls:
- Use HTTPS, SSH, and VPNs for sensitive traffic.
- Enable Dynamic ARP Inspection on managed switches where available.
- Use static ARP entries for critical systems where operationally practical.
- Segment networks so untrusted clients cannot share a broadcast domain.
- Watch for duplicate IP/MAC warnings from routers, switches, and endpoint tools.
"""
    print(text.strip())
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Build CLI parser."""

    parser = argparse.ArgumentParser(description=APP_NAME)
    subparsers = parser.add_subparsers(dest="command")

    snapshot = subparsers.add_parser("snapshot", help="Show current ARP/neighbor cache")
    snapshot.add_argument("--json", help="Optional JSON output path")
    snapshot.set_defaults(func=snapshot_command)

    interfaces = subparsers.add_parser("interfaces", help="List Scapy capture interfaces")
    interfaces.set_defaults(func=interfaces_command)

    monitor = subparsers.add_parser("monitor", help="Passively monitor ARP traffic for spoofing signs")
    monitor.add_argument("--interface", help="Capture interface name")
    monitor.add_argument("--duration", type=int, default=60, help="Capture duration in seconds; 0 means until Ctrl+C")
    monitor.add_argument("--gateway", help="Router/gateway IP to protect")
    monitor.add_argument("--gateway-mac", help="Trusted router/gateway MAC")
    monitor.add_argument("--allowlist", help="CSV with trusted ip,mac mappings")
    monitor.add_argument("--max-ips-per-mac", type=int, default=3, help="Alert when one MAC claims more than this many IPs")
    monitor.add_argument("--output-dir", default="reports", help="Report folder")
    monitor.add_argument("--confirm-authorized", action="store_true", help="Confirm you are authorized to monitor this LAN")
    monitor.set_defaults(func=monitor_command)

    simulate = subparsers.add_parser("simulate", help="Run an offline ARP spoofing demonstration")
    simulate.add_argument("--victim-ip", default="192.168.1.25")
    simulate.add_argument("--victim-mac", default="aa:aa:aa:aa:aa:aa")
    simulate.add_argument("--gateway-ip", default="192.168.1.1")
    simulate.add_argument("--gateway-mac", default="bb:bb:bb:bb:bb:bb")
    simulate.add_argument("--attacker-mac", default="cc:cc:cc:cc:cc:cc")
    simulate.set_defaults(func=simulate_command)

    explain = subparsers.add_parser("explain", help="Explain ARP spoofing and defenses")
    explain.set_defaults(func=explain_command)

    return parser


def main(argv: list[str] | None = None) -> int:
    """Program entry point."""

    parser = build_parser()
    args = parser.parse_args(sys.argv[1:] if argv is None else argv)
    if not hasattr(args, "func"):
        parser.print_help()
        return 2
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
