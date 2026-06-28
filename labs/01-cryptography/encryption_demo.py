#!/usr/bin/env python3
"""
Security+ Lab: Symmetric & Asymmetric Encryption Demo
Domain 1.0 - General Security Concepts
Demonstrates AES (symmetric) and RSA (asymmetric) encryption
"""

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
import base64
import pyfiglet

console = Console()

def demonstrate_symmetric_encryption():
    """Demonstrate AES-128 symmetric encryption using Fernet."""
    console.print(Panel.fit(
        "[bold cyan]Symmetric Encryption (AES-128 via Fernet)[/bold cyan]\n"
        "Same key is used for both encryption and decryption.\n"
        "Use cases: File encryption, database encryption, data at rest.",
        title="AES Symmetric Encryption"
    ))

    # Generate a key
    key = Fernet.generate_key()
    cipher = Fernet(key)

    message = "Sensitive MAPELEAD training data - Confidential!"

    console.print(f"\n[green]Original Message:[/green] {message}")
    console.print(f"[yellow]Encryption Key:[/yellow] {key.decode()}")

    # Encrypt
    encrypted = cipher.encrypt(message.encode())
    console.print(f"[red]Encrypted (Ciphertext):[/red] {encrypted.decode()}")

    # Decrypt
    decrypted = cipher.decrypt(encrypted).decode()
    console.print(f"[green]Decrypted:[/green] {decrypted}")

def demonstrate_asymmetric_encryption():
    """Demonstrate RSA asymmetric encryption."""
    console.print(Panel.fit(
        "[bold cyan]Asymmetric Encryption (RSA-2048)[/bold cyan]\n"
        "Public key encrypts, Private key decrypts.\n"
        "Use cases: Secure key exchange, digital signatures, HTTPS/TLS.",
        title="RSA Asymmetric Encryption"
    ))

    # Generate RSA key pair
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    # Serialize keys for display
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    console.print(f"\n[yellow]Private Key (keep secret!):[/yellow]")
    console.print(f"[dim]{private_pem.decode()[:200]}...[/dim]")
    console.print(f"\n[green]Public Key (can be shared):[/green]")
    console.print(f"[dim]{public_pem.decode()[:200]}...[/dim]")

    # Encrypt with public key
    message = "Secret mission details for SOC team"
    console.print(f"\n[green]Original:[/green] {message}")

    encrypted = public_key.encrypt(
        message.encode(),
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                     algorithm=hashes.SHA256(), label=None)
    )
    console.print(f"[red]Encrypted:[/red] {base64.b64encode(encrypted).decode()[:80]}...")

    # Decrypt with private key
    decrypted = private_key.decrypt(
        encrypted,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                     algorithm=hashes.SHA256(), label=None)
    )
    console.print(f"[green]Decrypted:[/green] {decrypted.decode()}")

def compare_encryption_types():
    """Compare symmetric vs asymmetric encryption."""
    table = Table(title="Encryption Types Comparison")
    table.add_column("Feature", style="cyan")
    table.add_column("Symmetric (AES)", style="green")
    table.add_column("Asymmetric (RSA)", style="yellow")

    comparisons = [
        ("Keys", "Single shared key", "Public/Private key pair"),
        ("Speed", "Fast ⚡", "Slow 🐢"),
        ("Key Distribution", "Challenging", "Easy (public can be shared)"),
        ("Use Case", "Bulk data encryption", "Key exchange, signatures"),
        ("Key Size", "128-256 bits", "2048-4096 bits"),
    ]

    for feature, sym, asym in comparisons:
        table.add_row(feature, sym, asym)

    console.print(table)

def main():
    console.print(pyfiglet.figlet_format("Crypto Lab", font="small"))

    demonstrate_symmetric_encryption()
    console.print("\n" + "=" * 60 + "\n")
    demonstrate_asymmetric_encryption()
    console.print("\n" + "=" * 60 + "\n")
    compare_encryption_types()

    console.print(Panel.fit(
        "[bold green]💡 Security+ Exam Tip:[/bold green]\n"
        "• Symmetric = Fast, same key, good for bulk data\n"
        "• Asymmetric = Slow, key pair, good for secure exchange\n"
        "• Hybrid systems use BOTH (TLS/HTTPS)\n"
        "• Never hardcode keys in production code!",
        title="Key Takeaway"
    ))

if __name__ == "__main__":
    main()
