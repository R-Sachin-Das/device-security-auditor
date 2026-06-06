# Multi-OS Security & Infrastructure Auditor Baseline Tool

A modular, fault-tolerant Python command-line utility engineered to perform deep-dive security posture analysis and real-time infrastructure health audits across diverse operating system ecosystems (**Android, Windows, Linux, and iOS**) from a centralized Kali Linux workstation.

This tool bridges mobile forensic exploration (via ADB/lightning connectivity) with remote enterprise Windows administrative tracking over encrypted virtual network switches.

---

## Key Features

- **Multi-OS Modular Architecture:** Built using Object-Oriented Programming (OOP) blueprints with dedicated auditing subclasses for distinct OS targets.
- **Fault-Tolerant Execution Wrapper:** Implements custom Python function decorators to handle runtime disconnections dynamically (`SubprocessError`), gracefully writing historical tracking logs without interrupting parent runtime flows.
- **Windows Registry & Hardening Diagnostics:** Uses secure NTLM-authenticated **WinRM (Windows Remote Management)** connection layers to audit active Windows Defender parameters, firewall profiles, and registry startup persistence keys (`HKLM\...\Run`).
- **Android Vulnerability Combing:** Interacts natively with the **Android Debug Bridge (ADB)** daemon to track active sideloading authorization variables (`install_non_market_apps`), verify kernel sandbox levels (SELinux), and scan for commercial stalkerware package signatures.

---

## 4. Architectural Data-Flow Diagram

```text
               +-----------------------------------------+
               |        Kali Linux Host System           |
               |       (Running: main.py Core)          |
               +-----------------------------------------+
                                    |
            +-----------------------+-----------------------+
            |                                               |
            v (USB Data Bus / Port 5037)                    v (Virtual Network / Port 5985)
+---------------------------------------+       +---------------------------------------+
|        Android Target Device          |       |          Windows Host System          |
+---------------------------------------+       +---------------------------------------+
|  1. Root Binary Check (which su)      |       |  1. Antivirus Active Check            |
|  2. SELinux Status (getenforce)       |       |  2. Firewall Profile Monitoring       |
|  3. Sideload Status (settings get)    |       |  3. HKLM Registry Autostart Forensic  |
|  4. Package Combing (pm list)         |       |  4. WMI Engine Resource Pull          |
+---------------------------------------+       +---------------------------------------+
            |                                               |
            +-----------------------+-----------------------+
                                    |
                                    v (Output Parsing Stream)
               +-----------------------------------------+
               |        Terminal Console Display         |
               |                   &                     |
               |         audit.log Logging File          |
               +-----------------------------------------+
