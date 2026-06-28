#!/usr/bin/env python3
"""
Security+ Lab: Cryptographic Hash Functions
Domain 1.0 - General Security Concepts
Objective: Demonstrate MD5, SHA-256, and SHA-512 hashing
"""

import hashlib
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
import pyfiglet

console = Console()

def calculate_hashes(data: str) -> dict:
    """Calculate multiple hash values for input data."""
    data_bytes = data.encode('utf-8')
    return {
        'MD5': hashlib.md5(data_bytes).hexdigest(),
        'SHA-1': hashlib.sha1(data_bytes).hexdigest(),
        'SHA-256': hashlib.sha256(data_bytes).hexdigest(),
        'SHA-512': hashlib.sha512(data_bytes).hexdigest(),
    }

def demonstrate_collision_resistance():
    """Show why MD5 is deprecated for security use."""
    console.print(Panel.fit(
        "[bold yellow]⚠️  Security Note: MD5 and SHA-1 are deprecated[/bold yellow]\n"
        "MD5 is vulnerable to collision attacks. Always use SHA-256 or higher for security.",
        title="Security Warning"
    ))

def hash_file(filepath: str) -> str:
    """Calculate SHA-256 hash of a file."""
    sha256_hash = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                sha256_hash.update(chunk)
        return sha256_hash.hexdigest()
    except FileNotFoundError:
        return "File not found"

def main():
    console.print(pyfiglet.figlet_format("Hash Lab", font="small"))
    console.print("[bold cyan]CompTIA Security+ - Cryptographic Hash Functions[/bold cyan]\n")

    # Demonstrate with sample data
    test_inputs = [
        "password123",
        "SecureP@ssw0rd!2024",
        "MAPELEAD Security Training",
        "The quick brown fox jumps over the lazy dog",
    ]

    for data in test_inputs:
        hashes = calculate_hashes(data)

        table = Table(title=f'Input: "{data}"', show_header=True, header_style="bold magenta")
        table.add_column("Algorithm", style="cyan", width=15)
        table.add_column("Hash Value", style="green", width=70)
        table.add_column("Length", justify="right", style="yellow")

        for algo, hash_val in hashes.items():
            table.add_row(algo, hash_val, str(len(hash_val)))

        console.print(table)
        console.print()

    demonstrate_collision_resistance()

    # File integrity check demo
    console.print("\n[bold cyan]📁 File Integrity Check (SHA-256)[/bold cyan]")
    console.print("Use this to verify file downloads haven't been tampered with.\n")

    # Create a sample file for demo
    sample_content = "This is a sensitive configuration file. Do not modify."
    with open("sample_file.txt", "w") as f:
        f.write(sample_content)

    file_hash = hash_file("sample_file.txt")
    console.print(f"[green]File:[/green] sample_file.txt")
    console.print(f"[green]SHA-256:[/green] {file_hash}")
    console.print("[dim]If even one character changes, the entire hash will be completely different.[/dim]")

if __name__ == "__main__":
    main()
