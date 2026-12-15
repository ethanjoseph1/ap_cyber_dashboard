import os
import json
from typing import List, Literal, Optional
import pandas as pd
from pydantic import BaseModel, Field


# ==============================================================================
# Structured Output Schemas (Pydantic)
# ==============================================================================
class SecurityIncident(BaseModel):
    incident_id: str = Field(description="Unique identifier like INC-001")
    title: str = Field(description="Concise, actionable SOC title for the incident")
    severity: Literal["Critical", "High", "Medium", "Low"] = Field(
        description="Assessed severity based on blast radius, privilege, and asset criticality"
    )
    confidence_score: int = Field(
        ge=0, le=100, description="Confidence (0-100) that these events form a true security incident"
    )
    attack_pattern: str = Field(
        description="MITRE ATT&CK tactic/technique summary (e.g., Credential Access -> Lateral Movement -> Exfiltration)"
    )
    start_time: str = Field(description="Timestamp of earliest correlated event")
    end_time: str = Field(description="Timestamp of latest correlated event")
    affected_users: List[str] = Field(description="List of user accounts involved")
    affected_assets: List[str] = Field(description="List of doors, servers, or workstations involved")
    source_ips: List[str] = Field(description="Relevant source IPs or badge readers")
    related_event_ids: List[str] = Field(
        description="Exact list of event_id values from the input log that belong to this incident"
    )
    executive_summary: str = Field(
        description="Clear 2-4 sentence narrative explaining the causal chain of events and why it is suspicious"
    )
    recommended_actions: List[str] = Field(
        description="Prioritized containment, eradication, and investigation steps for the SOC analyst"
    )


class IncidentAnalysisReport(BaseModel):
    total_events_analyzed: int
    benign_noise_filtered_count: int = Field(
        description="Estimated count of routine/benign events excluded from incidents"
    )
    overall_threat_level: Literal["Critical", "Elevated", "Guarded", "Low"]
    analyst_briefing: str = Field(
        description="High-level 2-3 sentence overview of the security posture across the entire log batch"
    )
    incidents: List[SecurityIncident]


# ==============================================================================
# Pre-filtering & Prompt Engineering
# ==============================================================================
SYSTEM_PROMPT = """You are a Tier-3 Principal SOC Analyst and Incident Responder.
Your job is to ingest a batch of raw physical and cyber security telemetry events (badge swipes, door alarms, authentication logs, IAM changes, network alerts, endpoint processes) and correlate them into distinct, high-signal Security Incidents.

Rules for Correlation & Triage:
1. FILTER OUT NOISE: Routine badge swipes, single mistyped passwords followed by normal logins, and standard VPN connections are benign background noise. Do NOT create incidents for isolated low-risk noise unless part of a broader attack chain.
2. CORRELATE MULTI-STAGE CHAINS: Group related events across time, user, source IP, or target asset into a SINGLE unified incident (e.g., brute force -> login -> privilege escalation -> exfiltration = 1 incident, not 4).
3. DETECT CYBER-PHYSICAL ANOMALIES: Pay close attention to impossible travel (physical badge swipe at HQ combined with foreign IP login) or physical door breaches followed by local server/USB activity.
4. GROUNDING: Every incident MUST cite exact `event_id` strings present in the provided logs. Do not hallucinate event IDs.
5. PRIORITIZE: Order incidents from highest severity to lowest severity.
"""


def prepare_events_payload(df: pd.DataFrame, max_events: int = 500) -> str:
    """Normalizes and serializes dataframe rows into a compact JSONL string for LLM context efficiency."""
    working_df = df.copy()
    if "timestamp" in working_df.columns:
        working_df = working_df.sort_values("timestamp")

    if len(working_df) > max_events:
        # Prioritize non-SUCCESS/alert rows while keeping surrounding context
        priority_mask = working_df["status"].astype(str).str.upper().isin(
            ["FAILURE", "DENIED", "ALERT", "CRITICAL", "WARNING"]
        )
        priority_df = working_df[priority_mask]
        normal_df = working_df[~priority_mask].head(max(0, max_events - len(priority_df)))
        working_df = pd.concat([priority_df, normal_df]).sort_values("timestamp").head(max_events)

    records = working_df.to_dict(orient="records")
    return json.dumps(records, indent=None)


# ==============================================================================
# Cloud LLM Providers
# ==============================================================================
def analyze_with_gemini(
    events_json: str,
    total_count: int,
    api_key: str,
    model_name: str = "gemini-2.5-flash",
) -> IncidentAnalysisReport:
    from google import genai
    from google.genai import types

    client = genai.Client(api_key=api_key)
    user_prompt = (
        f"Analyze the following {total_count} security events. Correlate related anomalies into "
        f"structured security incidents and filter out benign operational noise.\n\n"
        f"RAW_EVENTS_JSON:\n{events_json}"
    )

    response = client.models.generate_content(
        model=model_name,
        contents=user_prompt,
        config=types.GenerateContentConfig(
            system_instruction=SYSTEM_PROMPT,
            response_mime_type="application/json",
            response_schema=IncidentAnalysisReport,
            temperature=0.1,
        ),
    )
    data = json.loads(response.text)
    data["total_events_analyzed"] = total_count
    return IncidentAnalysisReport(**data)


def analyze_with_openai(
    events_json: str,
    total_count: int,
    api_key: str,
    model_name: str = "gpt-4o-mini",
) -> IncidentAnalysisReport:
    from openai import OpenAI

    client = OpenAI(api_key=api_key)
    user_prompt = (
        f"Analyze the following {total_count} security events. Correlate related anomalies into "
        f"structured security incidents and filter out benign operational noise.\n\n"
        f"RAW_EVENTS_JSON:\n{events_json}"
    )

    completion = client.beta.chat.completions.parse(
        model=model_name,
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt},
        ],
        response_format=IncidentAnalysisReport,
        temperature=0.1,
    )
    report = completion.choices[0].message.parsed
    report.total_events_analyzed = total_count
    return report


# ==============================================================================
# Deterministic Heuristic Fallback (Offline / Demo Mode without API Key)
# ==============================================================================
def analyze_with_heuristic_demo(df: pd.DataFrame) -> IncidentAnalysisReport:
    """
    Rule-based correlation fallback so users can test the dashboard UI immediately
    without spending API credits or before configuring a cloud API key.
    """
    incidents: List[SecurityIncident] = []
    used_ids = set()

    # Pattern 1: Account Takeover / Exfiltration (User with >3 failures + ALERT)
    fail_counts = df[df["status"].str.upper() == "FAILURE"].groupby("user").size()
    for user, count in fail_counts.items():
        if count >= 4:
            user_events = df[df["user"] == user]
            if (user_events["status"].str.upper() == "ALERT").any():
                # Grab failures, logins, IAM, and exfil events
                sus = user_events[
                    user_events["event_type"].isin(
                        ["AUTH_PASSWORD_FAILED", "AUTH_LOGIN", "IAM_ROLE_MODIFIED", "DATA_EXFIL_ALERT", "PHYSICAL_DOOR_UNLOCK"]
                    )
                ]
                eids = sus["event_id"].tolist()
                used_ids.update(eids)
                incidents.append(
                    SecurityIncident(
                        incident_id=f"INC-{len(incidents)+1:03d}",
                        title=f"Suspected Account Takeover & Data Exfiltration ({user})",
                        severity="Critical",
                        confidence_score=94,
                        attack_pattern="Credential Access -> MFA Fatigue -> Privilege Escalation -> Exfiltration",
                        start_time=str(sus["timestamp"].min()),
                        end_time=str(sus["timestamp"].max()),
                        affected_users=[user],
                        affected_assets=sorted(sus["target_asset"].unique().tolist()),
                        source_ips=sorted(sus["source_ip"].unique().tolist()),
                        related_event_ids=eids,
                        executive_summary=(
                            f"User '{user}' experienced {count} rapid password failures from an external IP shortly after "
                            f"badging into HQ physically, followed by a successful login, IAM privilege escalation, and a "
                            f"large outbound data transfer alert."
                        ),
                        recommended_actions=[
                            f"Immediately revoke active SSO sessions and IAM tokens for {user}.",
                            "Block outbound traffic to suspicious destination IPs at the perimeter firewall.",
                            "Reset user credentials and enforce hardware FIDO2 MFA.",
                        ],
                    )
                )

    # Pattern 2: Physical Intrusion + Server Tampering
    forced = df[df["event_type"].isin(["PHYSICAL_DOOR_FORCED", "USB_DEVICE_MOUNTED", "PROCESS_EXECUTION"])]
    if not forced.empty:
        # Include prior denied badge attempts at the same asset
        denied = df[(df["event_type"] == "PHYSICAL_DOOR_DENIED") & (df["target_asset"].isin(forced["target_asset"]))]
        combined = pd.concat([denied, forced]).drop_duplicates("event_id").sort_values("timestamp")
        eids = combined["event_id"].tolist()
        used_ids.update(eids)
        users = [u for u in combined["user"].unique().tolist() if u not in ("UNKNOWN", "LOCAL_CONSOLE")] or ["UNKNOWN"]
        incidents.append(
            SecurityIncident(
                incident_id=f"INC-{len(incidents)+1:03d}",
                title="Physical Breach of Restricted Server Room & Credential Dumping",
                severity="Critical",
                confidence_score=97,
                attack_pattern="Physical Access Breach -> Hardware Addition (USB) -> OS Credential Dumping",
                start_time=str(combined["timestamp"].min()),
                end_time=str(combined["timestamp"].max()),
                affected_users=users,
                affected_assets=sorted(combined["target_asset"].unique().tolist()),
                source_ips=sorted(combined["source_ip"].unique().tolist()),
                related_event_ids=eids,
                executive_summary=(
                    "Following repeated badge denials at HQ-Server-Room-B, a forced door alarm triggered. Within two minutes, "
                    "an unauthorized USB mass storage device was mounted on Domain Controller SRV-DC-01 and ntdsutil.exe "
                    "was executed to dump Active Directory credentials."
                ),
                recommended_actions=[
                    "Dispatch physical security to inspect HQ-Server-Room-B and review CCTV footage.",
                    "Isolate SRV-DC-01 from the network and initiate KRBTGT double password reset.",
                    "Interview associated badge holder and audit physical access logs.",
                ],
            )
        )

    # Pattern 3: Service Account Lateral Movement & Ransomware Prep
    svc_events = df[df["user"].str.startswith("svc_") & df["status"].str.upper().isin(["ALERT", "CRITICAL"])]
    if not svc_events.empty:
        svc_login = df[(df["user"].isin(svc_events["user"])) & (df["event_type"] == "AUTH_LOGIN")]
        combined = pd.concat([svc_login, svc_events]).drop_duplicates("event_id").sort_values("timestamp")
        eids = combined["event_id"].tolist()
        used_ids.update(eids)
        incidents.append(
            SecurityIncident(
                incident_id=f"INC-{len(incidents)+1:03d}",
                title="Service Account Compromise & Ransomware Pre-Deployment Activity",
                severity="High",
                confidence_score=91,
                attack_pattern="Valid Accounts (Service) -> Network Service Discovery -> Inhibit System Recovery",
                start_time=str(combined["timestamp"].min()),
                end_time=str(combined["timestamp"].max()),
                affected_users=sorted(combined["user"].unique().tolist()),
                affected_assets=sorted(combined["target_asset"].unique().tolist()),
                source_ips=sorted(combined["source_ip"].unique().tolist()),
                related_event_ids=eids,
                executive_summary=(
                    "Non-interactive service account 'svc_backup' performed an interactive RDP login, conducted an internal "
                    "SMB/WinRM port sweep across production servers, and deleted Volume Shadow Copies via vssadmin.exe."
                ),
                recommended_actions=[
                    "Disable 'svc_backup' immediately and quarantine source workstation WKSTN-IT-02.",
                    "Verify offline/immutable backup integrity across all targeted servers.",
                    "Block interactive RDP logons for all service accounts via Group Policy.",
                ],
            )
        )

    return IncidentAnalysisReport(
        total_events_analyzed=len(df),
        benign_noise_filtered_count=max(0, len(df) - len(used_ids)),
        overall_threat_level="Critical" if any(i.severity == "Critical" for i in incidents) else "Elevated",
        analyst_briefing=(
            f"Analyzed {len(df)} raw telemetry events and distilled {len(used_ids)} correlated alerts into "
            f"{len(incidents)} distinct high-severity security incidents, filtering out "
            f"{len(df) - len(used_ids)} routine operational events."
        ),
        incidents=incidents,
    )


def run_incident_triage(
    df: pd.DataFrame,
    provider: str,
    api_key: Optional[str] = None,
    model_name: Optional[str] = None,
) -> IncidentAnalysisReport:
    if provider == "Demo Heuristic (No API Key)" or not api_key:
        return analyze_with_heuristic_demo(df)

    events_json = prepare_events_payload(df)
    total_count = len(df)

    if provider == "Google Gemini":
        return analyze_with_gemini(
            events_json=events_json,
            total_count=total_count,
            api_key=api_key,
            model_name=model_name or "gemini-2.5-flash",
        )
    elif provider == "OpenAI":
        return analyze_with_openai(
            events_json=events_json,
            total_count=total_count,
            api_key=api_key,
            model_name=model_name or "gpt-4o-mini",
        )
    else:
        raise ValueError(f"Unsupported LLM provider: {provider}")
