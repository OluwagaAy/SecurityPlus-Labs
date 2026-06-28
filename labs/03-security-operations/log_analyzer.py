#!/usr/bin/env python3
"""
Security+ Lab: Log Analysis & Threat Detection
Domain 4.0 - Security Operations
Simulates SIEM-style log analysis and threat detection
"""

import re
import json
from datetime import datetime
from collections import Counter, defaultdict
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
import pyfiglet

console = Console()

SAMPLE_LOGS = """
2024-01-15 08:23:45,192.168.1.100,admin,LOGIN_SUCCESS,webserver
2024-01-15 08:24:12,192.168.1.105,user1,LOGIN_SUCCESS,webserver
2024-01-15 08:25:33,10.0.0.50,admin,LOGIN_FAILED,webserver
2024-01-15 08:25:35,10.0.0.50,admin,LOGIN_FAILED,webserver
2024-01-15 08:25:37,10.0.0.50,admin,LOGIN_FAILED,webserver
2024-01-15 08:25:39,10.0.0.50,admin,LOGIN_FAILED,webserver
2024-01-15 08:25:41,10.0.0.50,root,LOGIN_FAILED,webserver
2024-01-15 08:25:43,10.0.0.50,admin,LOGIN_FAILED,webserver
2024-01-15 09:10:22,192.168.1.100,admin,FILE_ACCESS,sensitive.doc
2024-01-15 09:15:00,192.168.1.200,attacker,MALWARE_DETECTED,trojan.exe
2024-01-15 09:20:11,192.168.1.105,user1,PRIVILEGE_ESCALATION,sudo
2024-01-15 10:05:33,172.16.0.10,admin,FIREWALL_BLOCK,outbound:443
2024-01-15 10:30:45,192.168.1.100,admin,LOGOUT,webserver
2024-01-15 11:00:00,10.0.0.99,scanner,PORT_SCAN,detection
2024-01-15 11:05:22,10.0.0.99,scanner,PORT_SCAN,detection
2024-01-15 11:10:00,192.168.1.50,user2,DATA_EXFIL,external:cloud
2024-01-15 11:30:15,192.168.1.100,admin,CONFIG_CHANGE,firewall
2024-01-15 12:00:00,10.0.0.50,admin,LOGIN_SUCCESS,webserver
2024-01-15 12:01:00,10.0.0.50,admin,BACKDOOR_ACCESS,shell
2024-01-15 12:30:00,192.168.1.200,attacker,RANSOMWARE_DETECT,encrypt
""".strip()

def parse_log_line(line: str) -> dict:
    """Parse a single log line into structured data."""
    parts = line.split(',')
    if len(parts) >= 5:
        return {
            'timestamp': parts[0],
            'source_ip': parts[1],
            'user': parts[2],
            'event_type': parts[3],
            'details': parts[4]
        }
    return None

def detect_brute_force(logs: list, threshold: int = 5) -> list:
    """Detect brute force login attempts."""
    ip_attempts = defaultdict(int)
    alerts = []

    for log in logs:
        if log['event_type'] == 'LOGIN_FAILED':
            ip_attempts[log['source_ip']] += 1
            if ip_attempts[log['source_ip']] == threshold:
                alerts.append({
                    'type': 'BRUTE_FORCE',
                    'ip': log['source_ip'],
                    'count': threshold,
                    'time': log['timestamp'],
                    'severity': 'HIGH'
                })
    return alerts

def detect_malware(logs: list) -> list:
    """Detect malware infections."""
    alerts = []
    for log in logs:
        if 'MALWARE' in log['event_type'] or 'RANSOMWARE' in log['event_type']:
            alerts.append({
                'type': log['event_type'],
                'ip': log['source_ip'],
                'file': log['details'],
                'time': log['timestamp'],
                'severity': 'CRITICAL'
            })
    return alerts

def detect_data_exfiltration(logs: list) -> list:
    """Detect potential data exfiltration."""
    alerts = []
    for log in logs:
        if 'EXFIL' in log['event_type'] or ('outbound' in log.get('details', '') and 'BLOCK' not in log['event_type']):
            alerts.append({
                'type': 'DATA_EXFILTRATION',
                'ip': log['source_ip'],
                'details': log['details'],
                'time': log['timestamp'],
                'severity': 'HIGH'
            })
    return alerts

def generate_report(logs: list, alerts: list):
    """Generate a security incident report."""
    console.print(pyfiglet.figlet_format("SIEM Report", font="small"))

    # Statistics
    event_counts = Counter(log['event_type'] for log in logs)
    ip_counts = Counter(log['source_ip'] for log in logs)

    console.print("\n[bold cyan]📊 Log Statistics[/bold cyan]")
    table = Table()
    table.add_column("Event Type", style="cyan")
    table.add_column("Count", style="green", justify="right")
    for event, count in event_counts.most_common():
        table.add_row(event, str(count))
    console.print(table)

    console.print("\n[bold cyan]🌐 Top Source IPs[/bold cyan]")
    ip_table = Table()
    ip_table.add_column("IP Address", style="cyan")
    ip_table.add_column("Events", style="green", justify="right")
    for ip, count in ip_counts.most_common(5):
        ip_table.add_row(ip, str(count))
    console.print(ip_table)

    # Alerts
    if alerts:
        console.print(f"\n[bold red]🚨 SECURITY ALERTS: {len(alerts)} detected[/bold red]")
        alert_table = Table(title="Threat Detection Results")
        alert_table.add_column("Time", style="cyan")
        alert_table.add_column("Type", style="red")
        alert_table.add_column("Source IP", style="yellow")
        alert_table.add_column("Severity", style="bold")
        alert_table.add_column("Details", style="green")

        for alert in alerts:
            severity_color = {"CRITICAL": "red", "HIGH": "yellow", "MEDIUM": "blue"}
            alert_table.add_row(
                alert['time'],
                alert['type'],
                alert['ip'],
                f"[{severity_color.get(alert['severity'], 'white')}]{alert['severity']}[/{severity_color.get(alert['severity'], 'white')}]",
                alert.get('details', alert.get('file', ''))
            )
        console.print(alert_table)

        # Recommendations
        console.print(Panel.fit(
            "[bold green]📋 Incident Response Recommendations:[/bold green]\n"
            "1. [red]CRITICAL[/red]: Isolate infected systems immediately\n"
            "2. [yellow]HIGH[/yellow]: Block brute-force source IPs at firewall\n"
            "3. [yellow]HIGH[/yellow]: Investigate data exfiltration paths\n"
            "4. Reset compromised credentials\n"
            "5. Review access controls and implement MFA",
            title="Response Actions"
        ))
    else:
        console.print("\n[green]✅ No threats detected in analyzed logs[/green]")

def main():
    console.print(pyfiglet.figlet_format("Log Analyzer", font="small"))

    # Parse sample logs
    logs = []
    for line in SAMPLE_LOGS.split('\n'):
        parsed = parse_log_line(line)
        if parsed:
            logs.append(parsed)

    console.print(f"[green]Parsed {len(logs)} log entries[/green]\n")

    # Run detection rules
    all_alerts = []
    all_alerts.extend(detect_brute_force(logs))
    all_alerts.extend(detect_malware(logs))
    all_alerts.extend(detect_data_exfiltration(logs))

    generate_report(logs, all_alerts)

if __name__ == "__main__":
    main()
