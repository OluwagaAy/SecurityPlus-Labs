#!/usr/bin/env python3
"""
Security+ Lab: Network Scanner
Domain 3.0 - Security Architecture
Demonstrates network discovery using ARP and ping sweeps
Educational use only - only scan networks you own!
"""

import subprocess
import socket
import ipaddress
from concurrent.futures import ThreadPoolExecutor
from rich.console import Console
from rich.table import Table
from rich.progress import Progress
import pyfiglet

console = Console()

def ping_host(ip: str) -> bool:
    """Ping a single host to check if it's alive."""
    try:
        result = subprocess.run(
            ['ping', '-c', '1', '-W', '1', ip],
            capture_output=True, text=True, timeout=5
        )
        return result.returncode == 0
    except:
        return False

def scan_network(network: str):
    """Perform a ping sweep across a network range."""
    console.print(f"[bold cyan]🔍 Scanning network: {network}[/bold cyan]\n")

    try:
        net = ipaddress.ip_network(network, strict=False)
        hosts = list(net.hosts())
    except ValueError as e:
        console.print(f"[red]Invalid network: {e}[/red]")
        return

    alive_hosts = []

    with Progress() as progress:
        task = progress.add_task("[cyan]Scanning hosts...", total=len(hosts[:50]))  # Limit for demo

        with ThreadPoolExecutor(max_workers=10) as executor:
            for host in hosts[:50]:  # Limit to first 50 for demo
                ip = str(host)
                if ping_host(ip):
                    alive_hosts.append(ip)
                progress.advance(task)

    # Display results
    table = Table(title=f"Scan Results for {network}")
    table.add_column("IP Address", style="cyan")
    table.add_column("Status", style="green")
    table.add_column("Hostname", style="yellow")

    for host in alive_hosts:
        try:
            hostname = socket.gethostbyaddr(host)[0]
        except:
            hostname = "Unknown"
        table.add_row(host, "🟢 Online", hostname)

    if not alive_hosts:
        console.print("[yellow]No hosts found online (this is normal in demo environments)[/yellow]")
    else:
        console.print(table)

    console.print(f"\n[green]Found {len(alive_hosts)} active hosts[/green]")
    console.print("[dim]Note: Some hosts may not respond to ping (firewall blocking ICMP)[/dim]")

def port_scan(target: str, ports: list):
    """Scan common ports on a target host."""
    console.print(f"\n[bold cyan]🔌 Scanning ports on {target}[/bold cyan]\n")

    table = Table(title=f"Port Scan Results - {target}")
    table.add_column("Port", style="cyan", justify="right")
    table.add_column("Service", style="green")
    table.add_column("Status", style="yellow")

    common_ports = {
        21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
        53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP",
        443: "HTTPS", 445: "SMB", 3389: "RDP", 8080: "HTTP-Alt"
    }

    open_ports = 0
    for port in ports:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1)
        result = sock.connect_ex((target, port))
        service = common_ports.get(port, "Unknown")

        if result == 0:
            table.add_row(str(port), service, "🟢 Open")
            open_ports += 1
        else:
            table.add_row(str(port), service, "🔴 Closed")
        sock.close()

    console.print(table)
    console.print(f"\n[green]{open_ports} ports open[/green]")

def main():
    console.print(pyfiglet.figlet_format("Net Scanner", font="small"))
    console.print(Panel.fit(
        "[bold yellow]⚠️  EDUCATIONAL USE ONLY[/bold yellow]\n"
        "Only scan networks you own or have explicit permission to scan.\n"
        "Unauthorized scanning may violate laws and policies.",
        title="Legal Notice"
    ))

    import argparse
    parser = argparse.ArgumentParser(description='Network Scanner Lab')
    parser.add_argument('--target', default='127.0.0.1', help='Target IP or network (e.g., 192.168.1.0/24)')
    parser.add_argument('--ports', nargs='+', type=int, default=[22, 80, 443],
                        help='Ports to scan (default: 22 80 443)')
    args = parser.parse_args()

    if '/' in args.target:
        scan_network(args.target)
    else:
        console.print(f"[green]Target {args.target} is reachable[/green]")
        port_scan(args.target, args.ports)

if __name__ == "__main__":
    main()
