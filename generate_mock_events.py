import csv
import random
import uuid
from datetime import datetime, timedelta
import argparse


USERS = [
    ("u_101", "alice.chen", "Engineering"),
    ("u_102", "marcus.vance", "Finance"),
    ("u_103", "elena.rostova", "IT_Admin"),
    ("u_104", "david.kim", "Sales"),
    ("u_105", "priya.patel", "HR"),
    ("u_106", "svc_backup", "Service_Account"),
    ("u_107", "tom.baker", "Facilities"),
]

DOORS = ["HQ-Main-Lobby", "HQ-Server-Room-B", "HQ-Finance-Wing", "HQ-Exec-Suite", "HQ-Loading-Dock"]
WORKSTATIONS = ["WKSTN-ENG-04", "WKSTN-FIN-12", "SRV-DC-01", "SRV-DB-PROD", "WKSTN-IT-02", "WKSTN-SALES-09"]
NORMAL_IPS = ["10.10.1.15", "10.10.1.22", "10.10.2.45", "10.10.4.88", "192.168.50.10"]
EXTERNAL_SUSPICIOUS_IPS = ["185.220.101.42", "45.155.205.91", "91.240.118.172", "203.0.113.77"]


def make_event(ts, event_type, user, role, src_ip, asset, status, details):
    return {
        "event_id": f"EVT-{uuid.uuid4().hex[:8].upper()}",
        "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "event_type": event_type,
        "user": user,
        "department": role,
        "source_ip": src_ip,
        "target_asset": asset,
        "status": status,
        "details": details,
    }


def generate_background_noise(start_time, duration_hours=24, count=140):
    events = []
    for _ in range(count):
        offset_sec = random.randint(0, duration_hours * 3600)
        ts = start_time + timedelta(seconds=offset_sec)
        _, user, dept = random.choice(USERS[:5])
        ip = random.choice(NORMAL_IPS)
        choice = random.random()

        if choice < 0.35:
            door = random.choice(["HQ-Main-Lobby", "HQ-Finance-Wing", "HQ-Loading-Dock"])
            events.append(make_event(
                ts, "PHYSICAL_DOOR_UNLOCK", user, dept, "BADGE-READER-01", door, "SUCCESS",
                f"Standard RFID badge swipe granted at {door}"
            ))
        elif choice < 0.70:
            wkstn = random.choice(["WKSTN-ENG-04", "WKSTN-FIN-12", "WKSTN-SALES-09"])
            events.append(make_event(
                ts, "AUTH_LOGIN", user, dept, ip, wkstn, "SUCCESS",
                "Kerberos TGT issued via corporate SSO"
            ))
        elif choice < 0.85:
            wkstn = random.choice(["WKSTN-ENG-04", "WKSTN-SALES-09"])
            events.append(make_event(
                ts, "AUTH_PASSWORD_FAILED", user, dept, ip, wkstn, "FAILURE",
                "Single mistyped password; succeeded on immediate retry"
            ))
        else:
            events.append(make_event(
                ts, "VPN_CONNECT", user, dept, "73.162.44.19", "VPN-GW-EAST", "SUCCESS",
                "Split-tunnel corporate VPN session established with MFA"
            ))
    return events


def inject_incident_1_impossible_travel_and_exfil(base_time):
    """Incident Chain 1: Brute force -> Impossible Travel VPN -> Privilege Escalation -> DB Exfiltration."""
    events = []
    user, dept = "marcus.vance", "Finance"
    attacker_ip = "185.220.101.42"  # Known Tor/proxy exit node

    # 1. Credential stuffing / brute force burst
    for i in range(8):
        events.append(make_event(
            base_time + timedelta(seconds=i * 12),
            "AUTH_PASSWORD_FAILED", user, dept, attacker_ip, "SSO-PORTAL-EXT", "FAILURE",
            f"Invalid password attempt #{i+1} from anomalous ASN (Tor Exit)"
        ))

    # 2. Successful login shortly after, despite user badging into HQ 10 mins earlier
    events.append(make_event(
        base_time - timedelta(minutes=8),
        "PHYSICAL_DOOR_UNLOCK", user, dept, "BADGE-READER-01", "HQ-Main-Lobby", "SUCCESS",
        "Physical badge swipe at HQ New Haven lobby"
    ))
    t_login = base_time + timedelta(minutes=2)
    events.append(make_event(
        t_login,
        "AUTH_LOGIN", user, dept, attacker_ip, "SSO-PORTAL-EXT", "SUCCESS",
        "Login succeeded after 8 failures; MFA push approved after 3 prompts (MFA fatigue)"
    ))

    # 3. Lateral movement & IAM role change
    events.append(make_event(
        t_login + timedelta(minutes=4),
        "IAM_ROLE_MODIFIED", user, dept, attacker_ip, "AWS-IAM-PROD", "SUCCESS",
        "Attached AdministratorAccess policy to temporary session token"
    ))

    # 4. Large outbound data transfer
    events.append(make_event(
        t_login + timedelta(minutes=9),
        "DATA_EXFIL_ALERT", user, dept, "10.10.2.45", "SRV-DB-PROD", "ALERT",
        "Outbound S3/HTTPS transfer of 4.8 GB (Q4_Payroll_and_M&A.tar.gz) to external IP 45.155.205.91"
    ))
    return events


def inject_incident_2_physical_tailgating_server_room(base_time):
    """Incident Chain 2: After-hours door forced/tailgated -> USB device inserted on Domain Controller."""
    events = []
    # 1. Repeated badge denials at Server Room B
    for i in range(4):
        events.append(make_event(
            base_time + timedelta(seconds=i * 15),
            "PHYSICAL_DOOR_DENIED", "david.kim", "Sales", "BADGE-READER-SRVB", "HQ-Server-Room-B", "DENIED",
            "Unauthorized clearance level for restricted server room"
        ))

    # 2. Door forced open / held open alarm
    t_breach = base_time + timedelta(minutes=1, seconds=30)
    events.append(make_event(
        t_breach,
        "PHYSICAL_DOOR_FORCED", "UNKNOWN", "Unknown", "SENSOR-SRVB-02", "HQ-Server-Room-B", "ALERT",
        "Magnetic contact broken without valid badge grant; door held open 48 seconds"
    ))

    # 3. Local console login + Rogue USB mass storage mounted on SRV-DC-01
    events.append(make_event(
        t_breach + timedelta(minutes=2),
        "USB_DEVICE_MOUNTED", "LOCAL_CONSOLE", "System", "127.0.0.1", "SRV-DC-01", "ALERT",
        "Unapproved USB Mass Storage device (VID_0781&PID_5581 SanDisk) mounted on Domain Controller"
    ))
    events.append(make_event(
        t_breach + timedelta(minutes=3, seconds=20),
        "PROCESS_EXECUTION", "LOCAL_CONSOLE", "System", "127.0.0.1", "SRV-DC-01", "ALERT",
        "Executed ntdsutil.exe 'ac i ntds' 'ifm' 'create full C:\Temp\dump' (NTDS.dit credential dump)"
    ))
    return events


def inject_incident_3_service_account_ransomware_prep(base_time):
    """Incident Chain 3: Service account used interactively -> Shadow copies deleted -> SMB sweep."""
    events = []
    user, dept = "svc_backup", "Service_Account"
    src_ip = "10.10.4.88"

    events.append(make_event(
        base_time,
        "AUTH_LOGIN", user, dept, src_ip, "WKSTN-IT-02", "SUCCESS",
        "Interactive RDP logon (LogonType 10) using non-interactive backup service account"
    ))
    for idx, target in enumerate(["WKSTN-ENG-04", "WKSTN-FIN-12", "WKSTN-SALES-09", "SRV-DB-PROD"]):
        events.append(make_event(
            base_time + timedelta(seconds=20 + idx * 8),
            "NETWORK_PORT_SCAN", user, dept, src_ip, target, "ALERT",
            "Rapid SMB (TCP/445) and WinRM (TCP/5985) connection attempts detected"
        ))
    events.append(make_event(
        base_time + timedelta(minutes=2),
        "SHADOW_COPY_DELETED", user, dept, src_ip, "SRV-DB-PROD", "CRITICAL",
        "Executed 'vssadmin.exe delete shadows /all /quiet' via WMI remote execution"
    ))
    return events


def main():
    parser = argparse.ArgumentParser(description="Generate synthetic security events CSV with embedded attack chains.")
    parser.add_argument("--output", default="sample_security_events.csv", help="Output CSV path")
    parser.add_argument("--noise", type=int, default=140, help="Number of benign background noise events")
    parser.add_argument("--seed", type=int, default=42, help="Random seed for reproducibility")
    args = parser.parse_args()

    random.seed(args.seed)
    start_time = datetime(2026, 12, 3, 0, 0, 0)

    all_events = []
    all_events.extend(generate_background_noise(start_time, duration_hours=24, count=args.noise))
    all_events.extend(inject_incident_1_impossible_travel_and_exfil(start_time + timedelta(hours=3, minutes=15)))
    all_events.extend(inject_incident_2_physical_tailgating_server_room(start_time + timedelta(hours=11, minutes=40)))
    all_events.extend(inject_incident_3_service_account_ransomware_prep(start_time + timedelta(hours=18, minutes=5)))

    # Sort chronologically so incidents are interleaved with background noise
    all_events.sort(key=lambda x: x["timestamp"])

    fieldnames = [
        "event_id", "timestamp", "event_type", "user", "department",
        "source_ip", "target_asset", "status", "details"
    ]
    with open(args.output, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(all_events)

    print(f"Generated {len(all_events)} security events -> {args.output}")


if __name__ == "__main__":
    main()
