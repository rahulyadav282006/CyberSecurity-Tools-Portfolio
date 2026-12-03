# Windows Firewall Defense Audit & Status Checker

## 1. Concept Overview
- **Category**: Level 2 – Core Host & Network Security (Project #27 in Project Roadmap)
- **Cybersecurity Concept**: Host-Based Intrusion Defense Systems (HIDS), Network Segmentation, CIS Benchmark Endpoint Hardening, and MITRE ATT&CK [T1562.004](https://attack.mitre.org/techniques/T1562/004/) (Impair Defenses: Disable or Modify System Firewall).
- **Safety Guarantee**: **100% Read-Only**. Does not modify any rules, change firewall settings, open/close ports, or disrupt internet traffic. Requires zero third-party pip dependencies.

---

## 2. Key Security Modules Covered

1. **Firewall Profile Barrier Inspection**:
   - Inspects the operational states (`ON` / `OFF`) of all 3 Windows profiles:
     - **Domain Profile**: Managed by enterprise Active Directory Group Policies.
     - **Private Profile**: Trusted home / office LANs.
     - **Public Profile**: Untrusted public Wi-Fi / hotspots (Strict Zero-Trust mode).
   - Validates that default ingress traffic is strictly set to `BlockInbound`.

2. **Active Network Connection Mapping**:
   - Maps physical/wireless network adapters (e.g., Wi-Fi, Ethernet) to determine which firewall profile is currently protecting the live connection.

3. **Attack Surface & Risky Port Exposure Audit**:
   - Audits inbound exposure across critical ports frequently targeted by ransomware, network worms, and lateral movement:
     - **Port 3389** (RDP - Remote Desktop Protocol)
     - **Port 445** (SMB - Server Message Block / EternalBlue / WannaCry)
     - **Port 135 / 139** (RPC / NetBIOS Session)
     - **Port 21 / 23** (FTP / Telnet - Unencrypted cleartext protocols)
     - **Port 5985** (WinRM - Windows Remote Management)
     - **Port 1433 / 3306** (SQL Database listeners)

4. **Security Health Scoring Engine (0 - 100)**:
   - Calculates a weighted defensive score and assigns letter grades (`A+` to `F`) with actionable CIS hardening recommendations.

---

## 3. Quick Run Guide

### A. Interactive Menu Mode (Recommended for Demos & Learning)
```powershell
cd d:\CyberSecurity_Projects\Windows_Firewall_Checker
py firewall_checker.py
```

### B. Command-Line Usage

1. **Quick Profile Status Overview:**
   ```powershell
   py firewall_checker.py status
   ```

2. **Full Defensive Security Audit & Scorecard:**
   ```powershell
   py firewall_checker.py audit
   ```

3. **Scan for High-Risk Open Inbound Ports:**
   ```powershell
   py firewall_checker.py rules
   ```

4. **Generate & Open Visual HTML Dashboard Report:**
   ```powershell
   py firewall_checker.py --html
   ```

5. **Export Clean JSON for SIEM & Automation Pipelines:**
   ```powershell
   py firewall_checker.py --json
   ```

---

## 4. Architecture & Design Principles

```mermaid
flowchart TD
    A["firewall_checker.py"] --> B["netsh advfirewall show allprofiles (Read-Only)"]
    A --> C["Get-NetConnectionProfile (PowerShell)"]
    A --> D["Get-NetFirewallPortFilter (Filtered Inbound Audit)"]
    
    B --> E["Profile Barriers (Domain, Private, Public)"]
    C --> F["Active Interface Mapping (Wi-Fi / Ethernet)"]
    D --> G["Risky Ports Scanner (RDP, SMB, Telnet, SQL)"]
    
    E --> H["Security Health Scoring Engine (0 - 100)"]
    F --> H
    G --> H
    
    H --> I["Terminal Scorecard"]
    H --> J["firewall_audit_report.html Dashboard"]
    H --> K["JSON Output for SIEM Pipelines"]
```
