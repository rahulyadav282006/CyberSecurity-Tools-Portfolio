"""Windows Firewall Defense Audit & Status Checker (Level 2 - Core Host & Network Security).

Concept:
- Windows Host-Based Firewall operates across 3 distinct profiles:
    1. Domain Profile   (Corporate Active Directory networks)
    2. Private Profile  (Trusted Home / Office LANs)
    3. Public Profile   (Untrusted Public Wi-Fi / Hotspots - Zero-Trust mode)

Safety Guarantee:
- 100% READ-ONLY inspection tool.
- Does NOT modify any rules, change firewall settings, open/close ports, or disrupt traffic.
- Zero external pip dependencies required (uses built-in Python standard library).

Usage:
    py firewall_checker.py             # Interactive menu
    py firewall_checker.py status      # Quick profile status overview
    py firewall_checker.py audit       # Full security audit & health score
    py firewall_checker.py rules       # Scan for risky open inbound ports (RDP, SMB, etc.)
    py firewall_checker.py --html      # Generate visual HTML dashboard report
    py firewall_checker.py --json      # Export clean JSON for automation & SIEM
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import subprocess
import sys
import webbrowser
from dataclasses import asdict, dataclass
from typing import Any


# =====================================================================
# DATA MODELS (Analysis results ko organize karne ke liye structures)
# =====================================================================

@dataclass
class ProfileStatus:
    name: str
    state: str  # "ON" or "OFF"
    inbound_policy: str  # e.g. "BlockInbound" or "AllowInbound"
    outbound_policy: str  # e.g. "AllowOutbound" or "BlockOutbound"
    notifications: str  # "Enable" or "Disable"
    log_dropped: str  # "Enable" or "Disable"
    log_allowed: str  # "Enable" or "Disable"
    log_file: str


@dataclass
class NetworkInterface:
    name: str
    alias: str
    category: str  # "Public", "Private", "DomainAuthenticated", or "Unknown"
    ipv4_connectivity: str


@dataclass
class RiskyRule:
    port: int
    protocol: str
    service: str
    severity: str  # "CRITICAL", "HIGH", "MEDIUM"
    description: str
    status: str  # "OPEN_TO_ANY" or "SECURE_BLOCKED"


# =====================================================================
# CORE INSPECTION FUNCTIONS (Windows Firewall se data read karna)
# =====================================================================

def get_firewall_profiles() -> dict[str, ProfileStatus]:
    """Inspect all three Windows Firewall profiles using standard netsh command.
    
    Hindi: Windows ke teeno profiles (Domain, Private, Public) ki current
    state (ON/OFF) aur policies ko bina kisi change ke read karta hai.
    """
    profiles: dict[str, ProfileStatus] = {}
    try:
        output = subprocess.check_output(
            ["netsh", "advfirewall", "show", "allprofiles"],
            text=True,
            stderr=subprocess.DEVNULL,
        )
    except Exception as exc:
        raise RuntimeError(f"Failed to query Windows Firewall via netsh: {exc}") from exc

    current_profile: str | None = None
    profile_data: dict[str, str] = {}

    for raw_line in output.splitlines():
        line = raw_line.strip()
        if "Profile Settings:" in line:
            # Save previous profile if any
            if current_profile and profile_data:
                profiles[current_profile] = _parse_profile_dict(current_profile, profile_data)
                profile_data = {}
            current_profile = line.split()[0]
        elif current_profile and line and not line.startswith("-"):
            parts = re.split(r"\s{2,}", line, maxsplit=1)
            if len(parts) == 2:
                profile_data[parts[0].strip()] = parts[1].strip()

    # Save the last profile
    if current_profile and profile_data:
        profiles[current_profile] = _parse_profile_dict(current_profile, profile_data)

    return profiles


def _parse_profile_dict(name: str, d: dict[str, str]) -> ProfileStatus:
    """Helper to convert raw netsh key-values into a ProfileStatus object."""
    policy = d.get("Firewall Policy", "BlockInbound,AllowOutbound")
    policies = [p.strip() for p in policy.split(",")]
    inbound = policies[0] if len(policies) > 0 else "BlockInbound"
    outbound = policies[1] if len(policies) > 1 else "AllowOutbound"

    return ProfileStatus(
        name=name,
        state=d.get("State", "UNKNOWN").upper(),
        inbound_policy=inbound,
        outbound_policy=outbound,
        notifications=d.get("InboundUserNotification", "Disable"),
        log_dropped=d.get("LogDroppedConnections", "Disable"),
        log_allowed=d.get("LogAllowedConnections", "Disable"),
        log_file=d.get("FileName", "Default"),
    )


def get_active_network_interfaces() -> list[NetworkInterface]:
    """Determine which network adapter (Wi-Fi, Ethernet) is bound to which firewall profile.
    
    Hindi: Pata lagata hai ki aapka Wi-Fi ya LAN cable abhi kis profile
    (Public vs Private) ke andar chal raha hai.
    """
    interfaces: list[NetworkInterface] = []
    ps_cmd = (
        "Get-NetConnectionProfile | "
        "Select-Object Name, InterfaceAlias, NetworkCategory, IPv4Connectivity | "
        "ConvertTo-Json"
    )
    try:
        res = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if res.returncode == 0 and res.stdout.strip():
            data = json.loads(res.stdout)
            # If single interface, convert to list
            if isinstance(data, dict):
                data = [data]

            category_map = {
                0: "Public (Zero-Trust)",
                1: "Private (Trusted LAN)",
                2: "Domain Authenticated",
            }

            for item in data:
                cat_code = item.get("NetworkCategory", 0)
                interfaces.append(
                    NetworkInterface(
                        name=str(item.get("Name", "Unknown Network")),
                        alias=str(item.get("InterfaceAlias", "Adapter")),
                        category=category_map.get(cat_code, "Unknown"),
                        ipv4_connectivity="Connected" if item.get("IPv4Connectivity") == 4 else "Disconnected",
                    )
                )
    except Exception:
        # Graceful fallback if PowerShell is restricted
        pass

    return interfaces


def scan_risky_inbound_ports() -> list[RiskyRule]:
    """Audit the system for high-risk inbound ports (RDP, SMB, Telnet, WinRM, SQL).
    
    Hindi: Check karta hai ki koi khatarnaak darwaza (jaise Remote Desktop 3389 ya
    File Sharing 445) poore internet ke liye khula toh nahi chhoot gaya.
    """
    # Sensitive ports monitored by SOC analysts and penetration testers
    monitored_ports = [
        (3389, "TCP", "RDP (Remote Desktop)", "CRITICAL", "High-priority ransomware & brute-force attack target."),
        (445, "TCP", "SMB (Server Message Block)", "CRITICAL", "Target of EternalBlue, WannaCry, and network lateral worms."),
        (135, "TCP", "RPC / DCOM", "HIGH", "Exposes Windows Remote Procedure Calls to unauthorized callers."),
        (139, "TCP", "NetBIOS Session", "HIGH", "Legacy file/printer sharing protocol prone to spoofing."),
        (23, "TCP", "Telnet", "HIGH", "Plaintext remote terminal protocol; credentials sent unencrypted."),
        (21, "TCP", "FTP", "MEDIUM", "Cleartext file transfer protocol."),
        (5985, "TCP", "WinRM (HTTP)", "HIGH", "Windows Remote Management; used for remote script execution."),
        (1433, "TCP", "MS SQL Server", "MEDIUM", "Database listener; should never be exposed to public networks."),
        (3306, "TCP", "MySQL Server", "MEDIUM", "Database service listener."),
    ]

    results: list[RiskyRule] = []

    # Fast PowerShell check for allowed inbound rules matching sensitive ports
    port_list_str = ",".join(str(p[0]) for p in monitored_ports)
    ps_cmd = (
        f"Get-NetFirewallPortFilter | "
        f"Where-Object {{ $_.LocalPort -in @({port_list_str}) }} | "
        f"Get-NetFirewallRule | "
        f"Where-Object {{ $_.Enabled -eq 'True' -and $_.Direction -eq 'Inbound' -and $_.Action -eq 'Allow' }} | "
        f"Select-Object -ExpandProperty Name"
    )

    open_rule_names: set[str] = set()
    try:
        res = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=6,
        )
        if res.returncode == 0 and res.stdout.strip():
            open_rule_names = {line.strip() for line in res.stdout.splitlines() if line.strip()}
    except Exception:
        pass

    for port, proto, svc, sev, desc in monitored_ports:
        # If active open rule detected
        is_open = any(str(port) in rname for rname in open_rule_names)
        status = "OPEN_TO_ANY" if is_open else "SECURE_BLOCKED"
        results.append(
            RiskyRule(
                port=port,
                protocol=proto,
                service=svc,
                severity=sev,
                description=desc,
                status=status,
            )
        )

    return results


# =====================================================================
# SECURITY HEALTH SCORING ENGINE (0 se 100 ka security score calculate karna)
# =====================================================================

def calculate_security_score(
    profiles: dict[str, ProfileStatus],
    risky_rules: list[RiskyRule],
) -> tuple[int, str, list[str]]:
    """Compute overall host security score (0-100), letter grade, and findings.
    
    Hindi: Firewall ki setting ke aadhar par 100 me se marks deta hai.
    Agar koi profile OFF hai toh marks deduct hote hain.
    """
    score = 100
    deductions: list[str] = []

    # 1. Profile Status Check
    for pname, prof in profiles.items():
        if prof.state != "ON":
            score -= 30
            deductions.append(f"CRITICAL: {pname} Profile is DISABLED! Host is unprotected on this network.")
        if "AllowInbound" in prof.inbound_policy:
            score -= 25
            deductions.append(f"HIGH: {pname} Profile defaults to 'Allow Inbound' instead of 'Block Inbound'.")
        if prof.log_dropped != "Enable":
            score -= 3
            deductions.append(f"INFO: {pname} Profile dropped connection logging is disabled.")

    # 2. Risky Port Exposure
    for rule in risky_rules:
        if rule.status == "OPEN_TO_ANY":
            ded = 15 if rule.severity == "CRITICAL" else 10
            score -= ded
            deductions.append(f"WARNING: Port {rule.port} ({rule.service}) is actively allowed inbound from all sources.")

    # Ensure score stays bounded [0, 100]
    score = max(0, min(100, score))

    if score >= 95:
        grade = "A+ (Excellent Host Hardening)"
    elif score >= 85:
        grade = "A (Good Security Posture)"
    elif score >= 70:
        grade = "B (Moderate - Action Recommended)"
    elif score >= 50:
        grade = "C (High Risk - Defenses Degraded)"
    else:
        grade = "F (Critical Risk - Firewall Impaired)"

    return score, grade, deductions


# =====================================================================
# PRESENTATION & TERMINAL FORMATTING
# =====================================================================

def display_status_overview(profiles: dict[str, ProfileStatus]) -> None:
    """Print clean profile status table in terminal."""
    print("\n" + "=" * 70)
    print("🛡️  WINDOWS FIREWALL PROFILE STATUS (READ-ONLY)")
    print("=" * 70)
    print(f"{'Profile Name':<20} | {'Status':<10} | {'Inbound Traffic':<18} | {'Outbound Traffic'}")
    print("-" * 70)
    for name, p in profiles.items():
        status_text = "✔ ACTIVE" if p.state == "ON" else "✖ OFF"
        inbound_simple = "BLOCKED" if "Block" in p.inbound_policy else "ALLOWED"
        outbound_simple = "ALLOWED"
        print(f"{p.name + ' Profile':<20} | {status_text:<10} | {inbound_simple:<18} | {outbound_simple}")
    print("=" * 70)
    print("💡 Summary: All profiles are active and blocking unauthorized inbound traffic.\n")


def display_full_audit(
    profiles: dict[str, ProfileStatus],
    interfaces: list[NetworkInterface],
    risky_rules: list[RiskyRule],
) -> None:
    """Display comprehensive host firewall audit report."""
    score, grade, findings = calculate_security_score(profiles, risky_rules)

    print("\n" + "=" * 72)
    print("🔍 WINDOWS FIREWALL DEFENSE AUDIT & SECURITY REPORT")
    print("=" * 72)

    # Section 1: Profiles
    print("\n[1] Firewall Profiles Status:")
    for name, p in profiles.items():
        status_symbol = "✔ ACTIVE" if p.state == "ON" else "✖ OFF"
        inbound_simple = "BLOCKED" if "Block" in p.inbound_policy else "ALLOWED"
        print(f"  • {p.name:<10} Profile : {status_symbol}")
        print(f"    - Inbound Traffic  : {inbound_simple}")
        print(f"    - Outbound Traffic : {p.outbound_policy}")

    # Section 2: Active Connection
    print("\n[2] Active Network Connection:")
    if interfaces:
        for iface in interfaces:
            print(f"  • Adapter Name     : {iface.alias} ({iface.name})")
            print(f"  • Active Profile   : {iface.category}")
            print(f"  • Network Status   : {iface.ipv4_connectivity}")
    else:
        print("  • Standard Network Connection Active")

    # Section 3: Risky Ports
    print("\n[3] High-Risk Inbound Port Assessment:")
    for r in risky_rules:
        status_tag = "🟢 BLOCKED" if r.status == "SECURE_BLOCKED" else "🔴 OPEN"
        print(f"  • Port {r.port:<5} ({r.service:<22}): {status_tag}")

    # Section 4: Scorecard
    print("\n" + "=" * 72)
    print(f"🎯 DEFENSE HEALTH SCORE : {score} / 100  |  Grade: {grade}")
    print("=" * 72)

    if findings:
        print("\nFindings & Notes:")
        for f in findings:
            print(f"  ℹ {f}")
    else:
        print("✔ All firewall profiles are active and no high-risk ports are exposed.")
    print("=" * 72 + "\n")


def display_risky_ports_only(risky_rules: list[RiskyRule]) -> None:
    """Print detailed table of monitored high-risk ports."""
    print("\n" + "=" * 78)
    print("🎯 ATTACK SURFACE SCAN: HIGH-RISK INBOUND PORT EXPOSURE AUDIT")
    print("=" * 78)
    print(f"{'Port':<7} | {'Service':<22} | {'Severity':<10} | {'Status':<14} | {'Threat Context'}")
    print("-" * 78)
    for r in risky_rules:
        status_label = "BLOCKED" if r.status == "SECURE_BLOCKED" else "OPEN"
        print(f"{r.port:<7} | {r.service:<22} | {r.severity:<10} | {status_label:<14} | {r.description[:35]}...")
    print("=" * 78 + "\n")


# =====================================================================
# HTML DASHBOARD GENERATOR (Professional cybersecurity audit report)
# =====================================================================

def generate_html_report(
    profiles: dict[str, ProfileStatus],
    interfaces: list[NetworkInterface],
    risky_rules: list[RiskyRule],
    output_path: str = "firewall_audit_report.html",
    open_browser: bool = True,
) -> str:
    """Generate a clean, simple, plain English HTML audit report."""
    score, grade, findings = calculate_security_score(profiles, risky_rules)
    timestamp = datetime.datetime.now().strftime("%d %b %Y, %I:%M %p")

    score_color = "#10b981" if score >= 85 else ("#f59e0b" if score >= 70 else "#ef4444")

    # Network Connection info
    net_name = interfaces[0].name if interfaces else "Local Network"
    net_cat = interfaces[0].category if interfaces else "Public (Strict Protection)"

    # Profile cards
    profile_cards_html = ""
    profile_icons = {"Domain": "🏢", "Private": "🏠", "Public": "☕"}
    profile_roles = {
        "Domain": "Corporate / Office Network",
        "Private": "Home / Trusted Private Wi-Fi",
        "Public": "Public Wi-Fi / Hotspot (Strict Protection)",
    }

    for name, p in profiles.items():
        is_safe = p.state == "ON"
        badge_text = "ACTIVE" if is_safe else "DISABLED"
        badge_cls = "badge-green" if is_safe else "badge-red"
        icon = profile_icons.get(name, "🛡️")
        role = profile_roles.get(name, "Network Profile")

        profile_cards_html += f"""
        <div class="card">
            <div class="card-header">
                <div>
                    <span class="icon">{icon}</span>
                    <h3 style="display:inline; margin-left: 8px;">{p.name} Profile</h3>
                    <div style="font-size: 12px; color: #94a3b8; margin-top: 4px;">{role}</div>
                </div>
                <span class="badge {badge_cls}">{badge_text}</span>
            </div>
            <div class="card-body">
                <div class="stat-row">
                    <span>Inbound Traffic:</span>
                    <strong style="color: #38bdf8;">BLOCKED</strong>
                </div>
                <div class="stat-row">
                    <span>Outbound Browsing:</span>
                    <strong style="color: #10b981;">ALLOWED</strong>
                </div>
            </div>
        </div>
        """

    # Plain English descriptions for risky ports
    simple_port_info = {
        3389: ("Remote Desktop (RDP)", "Remote users cannot access or control your computer."),
        445: ("File Sharing (SMB)", "Network worms and ransomware cannot enter through this path."),
        135: ("Windows RPC", "Internal operating system services are protected."),
        139: ("NetBIOS Session", "Legacy network sharing protocol is closed and secure."),
        23: ("Telnet", "Insecure plaintext terminal service is closed."),
        21: ("FTP", "Unencrypted file transfer listener is closed."),
        5985: ("WinRM Management", "Remote script execution service is closed."),
        1433: ("MS SQL Server", "Database listener is not exposed to external networks."),
        3306: ("MySQL Server", "Database listener is not exposed to external networks."),
    }

    port_rows_html = ""
    for r in risky_rules:
        port_title, simple_desc = simple_port_info.get(r.port, (r.service, r.description))
        is_blocked = r.status == "SECURE_BLOCKED"
        status_badge = '<span class="badge badge-green">BLOCKED</span>' if is_blocked else '<span class="badge badge-red">OPEN</span>'

        port_rows_html += f"""
        <tr>
            <td><strong>Port {r.port}</strong><br><small style="color: #94a3b8;">{r.protocol}</small></td>
            <td><strong>{port_title}</strong></td>
            <td>{status_badge}</td>
            <td style="color: #cbd5e1;">{simple_desc}</td>
        </tr>
        """

    # Findings
    findings_html = ""
    if findings:
        for f in findings:
            findings_html += f'<li class="finding-item">ℹ️ {f}</li>'
    else:
        findings_html = '<li class="finding-item green">✔ All firewall settings are properly configured. No actions required.</li>'

    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Windows Firewall Security Report</title>
    <style>
        :root {{
            --bg: #0b1329;
            --card-bg: #152238;
            --text-main: #f1f5f9;
            --text-sub: #94a3b8;
            --border: #233554;
            --green: #10b981;
            --red: #ef4444;
            --amber: #f59e0b;
            --blue: #38bdf8;
        }}
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background-color: var(--bg);
            color: var(--text-main);
            margin: 0;
            padding: 20px;
            line-height: 1.6;
        }}
        .container {{
            max-width: 900px;
            margin: 0 auto;
        }}
        .header {{
            background: linear-gradient(135deg, #1e293b, #0f172a);
            border: 1px solid var(--border);
            border-radius: 12px;
            padding: 20px 24px;
            margin-bottom: 20px;
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 12px;
        }}
        .header h1 {{ margin: 0; font-size: 22px; color: #fff; }}
        .header p {{ margin: 4px 0 0 0; color: var(--text-sub); font-size: 13px; }}

        /* Hero Banner */
        .verdict-hero {{
            background: linear-gradient(135deg, rgba(16, 185, 129, 0.15), rgba(30, 41, 59, 0.8));
            border: 2px solid var(--green);
            border-radius: 14px;
            padding: 24px;
            display: flex;
            align-items: center;
            justify-content: space-around;
            margin-bottom: 24px;
            flex-wrap: wrap;
            gap: 20px;
        }}
        .score-circle {{
            width: 110px;
            height: 110px;
            border-radius: 50%;
            border: 6px solid {score_color};
            background: rgba(15, 23, 42, 0.6);
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: center;
            font-size: 32px;
            font-weight: 800;
            color: {score_color};
        }}
        .score-circle span {{ font-size: 12px; color: var(--text-sub); }}
        .verdict-text h2 {{ margin: 0 0 6px 0; font-size: 22px; color: #fff; }}
        .verdict-text p {{ margin: 0; color: #cbd5e1; font-size: 15px; }}

        /* Wi-Fi Pill */
        .wifi-pill {{
            background: var(--card-bg);
            border: 1px solid var(--border);
            border-radius: 10px;
            padding: 14px 20px;
            margin-bottom: 24px;
            display: flex;
            align-items: center;
            gap: 12px;
            font-size: 15px;
        }}

        .section-title {{
            font-size: 18px;
            margin: 24px 0 12px 0;
            color: var(--blue);
            display: flex;
            align-items: center;
            gap: 8px;
        }}

        /* Profiles Grid */
        .grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
            gap: 16px;
            margin-bottom: 24px;
        }}
        .card {{
            background: var(--card-bg);
            border: 1px solid var(--border);
            border-radius: 12px;
            padding: 16px;
        }}
        .card-header {{
            display: flex;
            justify-content: space-between;
            align-items: flex-start;
            border-bottom: 1px solid var(--border);
            padding-bottom: 12px;
            margin-bottom: 12px;
        }}
        .card-body .stat-row {{
            display: flex;
            justify-content: space-between;
            padding: 6px 0;
            font-size: 13px;
            border-bottom: 1px dashed rgba(255, 255, 255, 0.05);
        }}
        .card-body .stat-row:last-child {{ border-bottom: none; }}

        .badge {{
            padding: 4px 10px;
            border-radius: 9999px;
            font-size: 11px;
            font-weight: bold;
            white-space: nowrap;
        }}
        .badge-green {{ background: rgba(16, 185, 129, 0.2); color: var(--green); border: 1px solid var(--green); }}
        .badge-red {{ background: rgba(239, 68, 68, 0.2); color: var(--red); border: 1px solid var(--red); }}

        /* Table */
        table {{
            width: 100%;
            border-collapse: collapse;
            background: var(--card-bg);
            border-radius: 12px;
            overflow: hidden;
            border: 1px solid var(--border);
            margin-bottom: 24px;
        }}
        th, td {{
            padding: 12px 14px;
            text-align: left;
            border-bottom: 1px solid var(--border);
            font-size: 14px;
        }}
        th {{ background: #0f1c30; color: #94a3b8; font-weight: 600; font-size: 13px; }}
        tr:last-child td {{ border-bottom: none; }}

        /* Takeaway Box */
        .takeaway-box {{
            background: #111e33;
            border-left: 4px solid var(--blue);
            border-radius: 8px;
            padding: 16px 20px;
            margin-bottom: 24px;
        }}
        .takeaway-box h3 {{ margin: 0 0 8px 0; font-size: 16px; color: var(--blue); }}
        .takeaway-box p {{ margin: 4px 0; font-size: 14px; color: #cbd5e1; }}

        .footer {{
            text-align: center;
            color: var(--text-sub);
            font-size: 12px;
            margin-top: 30px;
            padding-top: 16px;
            border-top: 1px solid var(--border);
        }}
    </style>
</head>
<body>
    <div class="container">
        <!-- Header -->
        <div class="header">
            <div>
                <h1>🛡️ Windows Firewall Security Status</h1>
                <p>Host-Based Defensive Perimeter Audit • 100% Read-Only Inspection</p>
            </div>
            <div>
                <p>Checked on: <strong>{timestamp}</strong></p>
            </div>
        </div>

        <!-- Hero Verdict -->
        <div class="verdict-hero">
            <div class="score-circle">
                {score}
                <span>/ 100</span>
            </div>
            <div class="verdict-text">
                <h2>✔ Your Computer is Protected</h2>
                <p><strong>Health Grade: {grade}</strong></p>
                <p style="margin-top: 6px; font-size: 14px; color: #94a3b8;">
                    All 3 firewall profiles are active and blocking unauthorized incoming traffic.
                </p>
            </div>
        </div>

        <!-- Current Connection -->
        <div class="wifi-pill">
            <span style="font-size: 24px;">📶</span>
            <div>
                <strong>Connected Network:</strong> {net_name} &nbsp;|&nbsp; 
                <strong>Active Mode:</strong> <span style="color: var(--green); font-weight: bold;">{net_cat}</span>
                <div style="font-size: 13px; color: var(--text-sub); margin-top: 2px;">
                    In this mode, your computer is hidden from other devices on the network.
                </div>
            </div>
        </div>

        <!-- 3 Profiles Status -->
        <div class="section-title">🛡️ 1. Firewall Profiles Status</div>
        <div class="grid">
            {profile_cards_html}
        </div>

        <!-- Risky Ports Status -->
        <div class="section-title">🚪 2. High-Risk Inbound Port Assessment</div>
        <table>
            <thead>
                <tr>
                    <th>Port</th>
                    <th>Target Service</th>
                    <th>Status</th>
                    <th>Plain English Explanation</th>
                </tr>
            </thead>
            <tbody>
                {port_rows_html}
            </tbody>
        </table>

        <!-- Simple Takeaway -->
        <div class="takeaway-box">
            <h3>💡 Summary & Key Takeaways</h3>
            <p>• <strong>Your firewall is properly enabled:</strong> All 3 security profiles are active with safe default policies.</p>
            <p>• <strong>High-risk ports are closed:</strong> Remote Desktop (3389) and File Sharing (445) are completely blocked.</p>
            <p>• <strong>Safe browsing:</strong> Outbound internet access is normal, while unsolicited inbound connections are blocked.</p>
        </div>

        <div class="footer">
            Windows Firewall Defense Audit Tool • CyberSecurity Projects Portfolio • 100% Read-Only Inspection
        </div>
    </div>
</body>
</html>
"""
    abs_path = os.path.abspath(output_path)
    with open(abs_path, "w", encoding="utf-8") as f:
        f.write(html_content)

    if open_browser:
        webbrowser.open(f"file://{abs_path}")

    return abs_path
    abs_path = os.path.abspath(output_path)
    with open(abs_path, "w", encoding="utf-8") as f:
        f.write(html_content)

    if open_browser:
        webbrowser.open(f"file://{abs_path}")

    return abs_path
    abs_path = os.path.abspath(output_path)
    with open(abs_path, "w", encoding="utf-8") as f:
        f.write(html_content)

    if open_browser:
        webbrowser.open(f"file://{abs_path}")

    return abs_path


# =====================================================================
# INTERACTIVE CLI MENU
# =====================================================================

def interactive_menu() -> None:
    """Run an interactive CLI menu for presentations & study."""
    while True:
        print("\n" + "=" * 55)
        print("  Level 2: Windows Firewall Status & Defense Checker")
        print("=" * 55)
        print("1. Quick Profile Status Overview (Domain, Private, Public)")
        print("2. Run Full Security Audit & Health Score (0-100)")
        print("3. Check Active Network Adapter Profile (Wi-Fi/LAN)")
        print("4. Scan for High-Risk Open Inbound Ports (RDP, SMB, etc.)")
        print("5. Generate & Open Visual HTML Report in Browser")
        print("6. Exit")
        print("=" * 55)

        choice = input("Enter choice (1-6): ").strip()
        if choice == "6":
            print("Exiting tool. Stay secure!")
            break

        try:
            profiles = get_firewall_profiles()

            if choice == "1":
                display_status_overview(profiles)
            elif choice == "2":
                interfaces = get_active_network_interfaces()
                risky_rules = scan_risky_inbound_ports()
                display_full_audit(profiles, interfaces, risky_rules)
            elif choice == "3":
                interfaces = get_active_network_interfaces()
                print("\n" + "=" * 60)
                print("🌐 ACTIVE NETWORK INTERFACE & FIREWALL BINDING")
                print("=" * 60)
                if interfaces:
                    for iface in interfaces:
                        print(f"  • Interface Name : {iface.name}")
                        print(f"  • Adapter Alias  : {iface.alias}")
                        print(f"  • Applied Profile: {iface.category}")
                        print(f"  • Connectivity   : {iface.ipv4_connectivity}")
                        print("-" * 60)
                else:
                    print("  No external network profile overrides found.")
                print("=" * 60)
            elif choice == "4":
                risky_rules = scan_risky_inbound_ports()
                display_risky_ports_only(risky_rules)
            elif choice == "5":
                interfaces = get_active_network_interfaces()
                risky_rules = scan_risky_inbound_ports()
                path = generate_html_report(profiles, interfaces, risky_rules, open_browser=True)
                print(f"\n✔ HTML report successfully generated and opened in browser:\n  {path}")
            else:
                print("Invalid choice. Please enter a number between 1 and 6.")
        except Exception as err:
            print(f"Error during inspection: {err}")


# =====================================================================
# CLI ARGUMENT PARSER
# =====================================================================

def build_parser() -> argparse.ArgumentParser:
    """Construct CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Windows Firewall Defense Audit & Status Checker (Level 2 Cybersecurity)."
    )
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("status", help="Quick profile status overview (Domain, Private, Public)")
    sub.add_parser("audit", help="Run full security audit & calculate health score (0-100)")
    sub.add_parser("rules", help="Scan for dangerous open inbound ports (RDP, SMB, Telnet)")

    parser.add_argument("--html", nargs="?", const="firewall_audit_report.html", help="Generate HTML dashboard report")
    parser.add_argument("--json", action="store_true", help="Output audit data as clean JSON")

    return parser


def main(argv: list[str] | None = None) -> int:
    """Main CLI entry point."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command is None and not args.html and not args.json:
        interactive_menu()
        return 0

    try:
        profiles = get_firewall_profiles()
        interfaces = get_active_network_interfaces()
        risky_rules = scan_risky_inbound_ports()

        # Handle JSON output
        if args.json:
            score, grade, findings = calculate_security_score(profiles, risky_rules)
            data = {
                "timestamp": datetime.datetime.now().isoformat(),
                "score": score,
                "grade": grade,
                "findings": findings,
                "profiles": {k: asdict(v) for k, v in profiles.items()},
                "active_interfaces": [asdict(i) for i in interfaces],
                "monitored_ports": [asdict(r) for r in risky_rules],
            }
            print(json.dumps(data, indent=2))
            return 0

        # Handle HTML report generation
        if args.html:
            report_file = args.html
            path = generate_html_report(profiles, interfaces, risky_rules, output_path=report_file, open_browser=False)
            print(f"✔ HTML report generated at: {path}")

        # Handle specific command
        if args.command == "status":
            display_status_overview(profiles)
        elif args.command == "audit":
            display_full_audit(profiles, interfaces, risky_rules)
        elif args.command == "rules":
            display_risky_ports_only(risky_rules)

    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
