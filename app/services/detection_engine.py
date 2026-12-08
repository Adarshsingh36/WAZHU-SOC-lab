import re
from pathlib import PureWindowsPath

from app.models.security_event import SecurityEvent


SUSPICIOUS_PATTERNS = [
    {
        "name": "Encoded PowerShell execution",
        "pattern": r"powershell(?:\.exe)?\s+.*-(?:enc|encodedcommand)\b",
        "score": 40,
        "description": "PowerShell is being launched with an encoded command.",
    },
    {
        "name": "PowerShell download activity",
        "pattern": r"\b(?:downloadstring|downloadfile|invoke-webrequest|iwr)\b",
        "score": 30,
        "description": "Command line contains a PowerShell download-related command.",
    },
    {
        "name": "Certutil download or decoding",
        "pattern": r"certutil(?:\.exe)?\s+.*(?:-urlcache|-decode|-decodehex)",
        "score": 30,
        "description": "Certutil is being used for download or decoding activity.",
    },
    {
        "name": "Suspicious script interpreter activity",
        "pattern": r"(?:mshta|wscript|cscript)(?:\.exe)?\s+.*(?:https?://|\\\\)",
        "score": 35,
        "description": "A script interpreter is being launched with a remote URL or network path.",
    },
    {
        "name": "PowerShell encoded content hidden in command",
        "pattern": r"\bfrombase64string\b",
        "score": 25,
        "description": "Command line contains Base64 decoding functionality.",
    },
]


# Scores represent detection evidence, not proof of compromise.
WAZUH_RULE_DETECTIONS = {
    "92219": {
        "name": "Possible DLL search-order hijacking",
        "score": 30,
        "description": "Wazuh detected a possible DLL search-order hijacking pattern. Validate the file, process, and surrounding activity.",
    },
    "92213": {
        "name": "Executable dropped in a malware-used folder",
        "score": 30,
        "description": "Wazuh detected an executable created in a directory commonly used by malware.",
    },
    "92205": {
        "name": "PowerShell executable creation",
        "score": 25,
        "description": "Wazuh detected PowerShell creating an executable file.",
    },
    "92052": {
        "name": "Abnormal command prompt parent process",
        "score": 25,
        "description": "Wazuh detected command prompt execution initiated by an abnormal process.",
    },
    "92032": {
        "name": "Suspicious Windows command-shell execution",
        "score": 25,
        "description": "Wazuh detected suspicious Windows command-shell activity.",
    },
    "92200": {
        "name": "Script created in a user-writable location",
        "score": 20,
        "description": "Wazuh detected a scripting file created under a Windows Temp or user directory.",
    },
    "92217": {
        "name": "Executable dropped in Windows root folder",
        "score": 25,
        "description": "Wazuh detected an executable created in the Windows root directory.",
    },
}


SUSPICIOUS_PARENT_PROCESSES = {
    "winword.exe", "excel.exe", "powerpnt.exe",
    "outlook.exe", "wscript.exe", "cscript.exe",
    "mshta.exe",
}

WRITABLE_PATH_MARKERS = (
    "\\appdata\\local\\temp\\",
    "\\windows\\temp\\",
    "\\users\\public\\",
    "\\appdata\\roaming\\",
)

EXECUTABLE_EXTENSIONS = {
    ".exe", ".dll", ".scr", ".bat", ".cmd",
    ".ps1", ".vbs", ".js", ".hta",
}


def _target_filename(event: SecurityEvent) -> str:
    if event.target_filename:
        return event.target_filename

    data = event.raw_event.get("data", {})
    windows = data.get("win", {})
    eventdata = windows.get("eventdata", {})
    return str(eventdata.get("targetFilename") or "")


def _add_finding(findings: list, name: str, description: str, evidence: str):
    if any(item["name"] == name for item in findings):
        return

    findings.append({
        "name": name,
        "description": description,
        "evidence": evidence,
    })


def analyze_event(event: SecurityEvent) -> dict:
    findings = []
    score = 0

    command = event.command_line or ""
    process = (event.process_name or "").lower()
    parent = (event.parent_process or "").lower()
    target = _target_filename(event)
    target_lower = target.lower()

    rule_id = str(event.rule_id or "")

    # 1. Wazuh severity provides supporting context.
    wazuh_score = min(max(event.rule_level or 0, 0), 15) // 2
    score += wazuh_score

    # 2. Rule-aware detections.
    rule_detection = WAZUH_RULE_DETECTIONS.get(rule_id)

    if rule_detection:
        score += rule_detection["score"]

        _add_finding(
            findings,
            rule_detection["name"],
            rule_detection["description"],
            f"Rule ID: {rule_id} | {event.description or 'No additional description'}",
        )

        # Preserve Windows Update staging context without declaring it safe.
        if (
            rule_id == "92219"
            and "\\windows\\softwaredistribution\\download\\" in target_lower
        ):
            _add_finding(
                findings,
                "Windows Update staging path observed",
                "The DLL was created under the Windows SoftwareDistribution download directory. This is contextual evidence and does not independently establish whether the activity is legitimate.",
                target,
            )

    # 3. Analyze command-line indicators.
    for indicator in SUSPICIOUS_PATTERNS:
        if re.search(indicator["pattern"], command, re.IGNORECASE):
            score += indicator["score"]
            _add_finding(
                findings,
                indicator["name"],
                indicator["description"],
                command,
            )

    # 4. Detect suspicious parent-child process relationships.
    parent_name = PureWindowsPath(parent).name if parent else ""
    process_name = PureWindowsPath(process).name if process else ""

    if (
        process_name in {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe"}
        and parent_name in SUSPICIOUS_PARENT_PROCESSES
    ):
        score += 30
        _add_finding(
            findings,
            "Suspicious parent-child process relationship",
            "A script or command interpreter was launched by an application or script host commonly abused to initiate execution.",
            f"Parent: {event.parent_process}; Child: {event.process_name}",
        )

    # 5. Generic file-creation detection.
    # Avoid double-counting file activity already represented by a rule mapping.
    file_rule_ids = {"92219", "92213", "92205", "92200", "92217"}

    if (
        event.windows_event_id == "11"
        and target
        and rule_id not in file_rule_ids
    ):
        extension = PureWindowsPath(target).suffix.lower()
        in_writable_location = any(
            marker in target_lower for marker in WRITABLE_PATH_MARKERS
        )
        policy_test_artifact = "__psscriptpolicytest_" in target_lower

        if (
            in_writable_location
            and extension in EXECUTABLE_EXTENSIONS
            and not policy_test_artifact
        ):
            score += 20
            _add_finding(
                findings,
                "Executable or script created in writable location",
                "A potentially executable file was created in a user-writable directory. This requires contextual investigation.",
                target,
            )

    # 6. MITRE ATT&CK context.
    high_interest_techniques = {
        "T1059", "T1105", "T1055", "T1547", "T1562",
    }
    matched_techniques = high_interest_techniques.intersection(event.mitre_ids)

    if matched_techniques:
        score += 3
        _add_finding(
            findings,
            "MITRE ATT&CK technique mapped",
            "Wazuh mapped this alert to a technique that merits investigation. This mapping alone does not establish malicious activity.",
            ", ".join(sorted(matched_techniques)),
        )

    score = min(score, 100)

    return {
        "alert_id": event.alert_id,
        "hostname": event.hostname,
        "rule_id": event.rule_id,
        "description": event.description,
        "wazuh_severity": event.rule_level,
        "risk_score": score,
        "risk_level": classify_risk(score),
        "findings": findings,
        "mitre_ids": event.mitre_ids,
        "requires_investigation": score >= 30,
        "verdict": "REQUIRES_REVIEW" if score >= 30 else "NO_STRONG_INDICATOR",
    }


def calculate_risk_score(event: SecurityEvent) -> int:
    return analyze_event(event)["risk_score"]


def classify_risk(score: int) -> str:
    if score >= 80:
        return "CRITICAL"
    if score >= 60:
        return "HIGH"
    if score >= 30:
        return "MEDIUM"
    return "LOW"
