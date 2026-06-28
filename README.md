# Security+ Practical Labs 🛡️

> A collection of hands-on labs and exercises designed to reinforce CompTIA Security+ (SY0-701) exam objectives through practical application.

[![Security+](https://img.shields.io/badge/CompTIA-Security%2B-red?style=for-the-badge)](https://www.comptia.org/certifications/security)
[![Python](https://img.shields.io/badge/Python-3.8%2B-blue?style=for-the-badge&logo=python)](https://python.org)
[![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)](LICENSE)

---

## 📚 Lab Categories

| Domain | Topic | Labs |
|--------|-------|------|
| **1.0** | General Security Concepts | Hashing Lab, Encryption Demo, PKI Simulation |
| **2.0** | Threats, Vulnerabilities & Mitigations | Threat Analysis, Vulnerability Scan, Malware Analysis |
| **3.0** | Security Architecture | Network Segmentation, Secure Config, Zero Trust Model |
| **4.0** | Security Operations | Log Analysis, Incident Response, SIEM Basics |
| **5.0** | Security Program Management | Risk Assessment, Policy Creation, Compliance Check |

---

## 🚀 Getting Started

### Prerequisites
- Python 3.8+
- Linux/macOS/Windows with WSL
- Basic networking knowledge

### Installation
```bash
git clone https://github.com/OluwagaAy/SecurityPlus-Labs.git
cd SecurityPlus-Labs
pip install -r requirements.txt
```

---

## 🧪 Featured Labs

### 🔐 Lab 1: Cryptography & Hashing
```bash
cd labs/01-cryptography
python hash_comparison.py
python encryption_demo.py
```

### 🌐 Lab 2: Network Security Scanner
```bash
cd labs/02-network-security
python network_scanner.py --target 192.168.1.0/24
python port_scanner.py --target 192.168.1.1
```

### 🚨 Lab 3: Log Analysis & SIEM
```bash
cd labs/03-security-operations
python log_analyzer.py --log sample_logs/auth.log
python threat_detector.py
```

### 🔍 Lab 4: Vulnerability Assessment
```bash
cd labs/04-vulnerability
python vulnerability_scanner.py --target localhost
python risk_calculator.py
```

---

## 📁 Repository Structure

```
SecurityPlus-Labs/
├── labs/
│   ├── 01-cryptography/
│   ├── 02-network-security/
│   ├── 03-security-operations/
│   ├── 04-vulnerability/
│   └── 05-program-management/
├── study-guides/
├── practice-questions/
├── cheat-sheets/
├── requirements.txt
└── README.md
```

---

## 🎯 Who Is This For?

- **Students** preparing for CompTIA Security+ certification
- **Instructors** looking for practical lab materials
- **Professionals** wanting hands-on cybersecurity experience
- **SOC Analysts** building foundational skills

---

## 🤝 Contributing

Contributions are welcome! Feel free to submit issues or pull requests.

---

<div align="center">

**Maintained by [MAPELEAD](https://www.mapelead.com) | Built with ❤️ by Coach Ay**

</div>
