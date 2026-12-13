"""Behavior & command analyzer for Windows Batch scripts.

Inspects PowerShell invocations, file/folder manipulation, registry tampering,
network behavior, process execution / LOLBins, persistence, defense evasion,
reconnaissance, and credential access with line-level evidence.
"""

from dataclasses import dataclass
import re
from collections import Counter

from app.static_analysis.schemas import (
    BehaviorCategory,
    ParsedBatchScript,
    SeverityLevel,
    StaticFinding,
)


@dataclass(frozen=True)
class BehaviorRule:
    """Declarative static detection rule mapped to behavior group and severity."""

    rule_id: str
    title: str
    category: BehaviorCategory
    severity: SeverityLevel
    pattern: re.Pattern[str]
    weight: float
    explanation: str


_RULES: list[BehaviorRule] = [
    # --- PowerShell ---
    BehaviorRule(
        rule_id="PS-001",
        title="Encoded PowerShell Execution",
        category="powershell",
        severity="high",
        pattern=re.compile(
            r"\b(?:powershell|pwsh)(?:\.exe)?\b.*(?:\s-(?:e|ec|en|enc|encodedcommand)\s+)",
            re.IGNORECASE,
        ),
        weight=26.0,
        explanation="Invokes PowerShell with a Base64-encoded command to conceal payload logic.",
    ),
    BehaviorRule(
        rule_id="PS-002",
        title="Hidden/Bypass PowerShell Execution",
        category="powershell",
        severity="high",
        pattern=re.compile(
            r"\b(?:powershell|pwsh)(?:\.exe)?\b.*(?:(?:-w|-windowstyle)\s+hidden|-(?:ep|executionpolicy)\s+bypass)",
            re.IGNORECASE,
        ),
        weight=20.0,
        explanation="Runs PowerShell with ExecutionPolicy Bypass and/or Hidden window flags.",
    ),
    BehaviorRule(
        rule_id="PS-003",
        title="PowerShell In-Memory Download & Execute",
        category="powershell",
        severity="critical",
        pattern=re.compile(
            r"(?:iex|invoke-expression).*(?:downloadstring|invoke-webrequest|iwr|irm|invoke-restmethod|webclient|frombase64string)|"
            r"(?:downloadstring|invoke-webrequest|webclient).*(?:iex|invoke-expression)",
            re.IGNORECASE,
        ),
        weight=35.0,
        explanation="Downloads or decodes remote code directly into memory for immediate execution.",
    ),
    BehaviorRule(
        rule_id="PS-004",
        title="PowerShell Invocation",
        category="powershell",
        severity="low",
        pattern=re.compile(r"\b(?:powershell|pwsh)(?:\.exe)?\b", re.IGNORECASE),
        weight=6.0,
        explanation="Invokes PowerShell from Batch; benign in admin scripts unless combined with evasion or download-execute.",
    ),
    # --- Defense Evasion & Security Tampering ---
    BehaviorRule(
        rule_id="EVA-001",
        title="Windows Defender Tampering or Exclusion",
        category="defense_evasion",
        severity="critical",
        pattern=re.compile(
            r"(?:Set-MpPreference|Add-MpPreference).*(?:DisableRealtimeMonitoring|DisableBehaviorMonitoring|DisableIOAVProtection|ExclusionPath|ExclusionExtension|ExclusionProcess)|"
            r"DisableAntiSpyware|DisableRealtimeMonitoring",
            re.IGNORECASE,
        ),
        weight=35.0,
        explanation="Attempts to disable Microsoft Defender protections or add malicious scan exclusions.",
    ),
    BehaviorRule(
        rule_id="EVA-002",
        title="Volume Shadow Copy / Recovery Destruction",
        category="defense_evasion",
        severity="critical",
        pattern=re.compile(
            r"\bvssadmin(?:\.exe)?\b.*delete\s+shadows|"
            r"\bwmic(?:\.exe)?\b.*shadowcopy\s+delete|"
            r"\bbcdedit(?:\.exe)?\b.*(?:recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)|"
            r"\bwbadmin(?:\.exe)?\b.*delete\s+(?:catalog|systemstatebackup)",
            re.IGNORECASE,
        ),
        weight=40.0,
        explanation="Deletes Volume Shadow Copies or disables Windows recovery — classic ransomware behavior.",
    ),
    BehaviorRule(
        rule_id="EVA-003",
        title="Windows Firewall Disabling",
        category="defense_evasion",
        severity="high",
        pattern=re.compile(
            r"\bnetsh(?:\.exe)?\b.*(?:advfirewall\s+set\s+\w+\s+state\s+off|firewall\s+set\s+opmode\s+(?:mode=)?disable)",
            re.IGNORECASE,
        ),
        weight=25.0,
        explanation="Disables Windows Defender Firewall profiles to allow unrestricted network traffic.",
    ),
    BehaviorRule(
        rule_id="EVA-004",
        title="Windows Event Log Clearing",
        category="defense_evasion",
        severity="high",
        pattern=re.compile(r"\bwevtutil(?:\.exe)?\b.*\b(?:cl|clear-log)\b", re.IGNORECASE),
        weight=26.0,
        explanation="Clears Windows Event Logs to erase forensic evidence of execution.",
    ),
    BehaviorRule(
        rule_id="EVA-005",
        title="Security / Backup Process Termination",
        category="defense_evasion",
        severity="high",
        pattern=re.compile(
            r"\btaskkill(?:\.exe)?\b.*(?:/im|/f).*(?:msmpeng|defender|avp|mcshield|ekrn|sophos|sqlservr|mysqld|vssvc|backup|edr)",
            re.IGNORECASE,
        ),
        weight=25.0,
        explanation="Forcefully terminates security, database, or backup processes.",
    ),
    BehaviorRule(
        rule_id="EVA-006",
        title="Hidden/System File Attribute Concealment",
        category="defense_evasion",
        severity="medium",
        pattern=re.compile(r"\battrib(?:\.exe)?\b.*\+[hs].*\+[hs]", re.IGNORECASE),
        weight=14.0,
        explanation="Marks files as both Hidden (+h) and System (+s) to conceal artifacts from users.",
    ),
    # --- Network Behavior ---
    BehaviorRule(
        rule_id="NET-001",
        title="Certutil Remote File Download",
        category="network",
        severity="high",
        pattern=re.compile(r"\bcertutil(?:\.exe)?\b.*(?:-urlcache|-split).*https?://", re.IGNORECASE),
        weight=28.0,
        explanation="Abuses certutil.exe (LOLBin) to download a remote payload over HTTP/HTTPS.",
    ),
    BehaviorRule(
        rule_id="NET-002",
        title="BITSAdmin Remote File Transfer",
        category="network",
        severity="high",
        pattern=re.compile(r"\bbitsadmin(?:\.exe)?\b.*(?:/transfer|/addfile)", re.IGNORECASE),
        weight=24.0,
        explanation="Uses bitsadmin.exe to download remote files in the background.",
    ),
    BehaviorRule(
        rule_id="NET-003",
        title="CLI HTTP Download (curl / wget / Invoke-WebRequest)",
        category="network",
        severity="medium",
        pattern=re.compile(
            r"\b(?:curl|wget|invoke-webrequest|iwr|start-bitstransfer)\b.*https?://",
            re.IGNORECASE,
        ),
        weight=15.0,
        explanation="Downloads content from a remote HTTP/HTTPS endpoint.",
    ),
    BehaviorRule(
        rule_id="NET-004",
        title="Remote Script Execution via MSHTA / Rundll32 / Regsvr32",
        category="network",
        severity="critical",
        pattern=re.compile(
            r"\b(?:mshta|regsvr32|rundll32)(?:\.exe)?\b.*https?://",
            re.IGNORECASE,
        ),
        weight=35.0,
        explanation="Directly fetches and executes remote code via a signed Windows binary (LOLBin).",
    ),
    # --- Persistence ---
    BehaviorRule(
        rule_id="PER-001",
        title="Registry Run / RunOnce Persistence",
        category="persistence",
        severity="high",
        pattern=re.compile(
            r"\breg(?:\.exe)?\b\s+add\b.*\\CurrentVersion\\(?:Run|RunOnce|RunServices)",
            re.IGNORECASE,
        ),
        weight=26.0,
        explanation="Adds an autostart entry under Windows Registry Run/RunOnce keys.",
    ),
    BehaviorRule(
        rule_id="PER-002",
        title="Scheduled Task Creation",
        category="persistence",
        severity="high",
        pattern=re.compile(r"\bschtasks(?:\.exe)?\b.*/create\b", re.IGNORECASE),
        weight=22.0,
        explanation="Creates a scheduled task that can maintain persistence or execute with elevated privileges.",
    ),
    BehaviorRule(
        rule_id="PER-003",
        title="Windows Service Creation / Hijacking",
        category="persistence",
        severity="high",
        pattern=re.compile(r"\bsc(?:\.exe)?\b\s+(?:create|config)\b.*binpath=", re.IGNORECASE),
        weight=24.0,
        explanation="Creates or modifies a Windows service binary path for persistent execution.",
    ),
    BehaviorRule(
        rule_id="PER-004",
        title="Startup Folder Artifact Placement",
        category="persistence",
        severity="high",
        pattern=re.compile(
            r"\b(?:copy|xcopy|move|robocopy)\b.*\\Start Menu\\Programs\\Startup",
            re.IGNORECASE,
        ),
        weight=24.0,
        explanation="Copies or moves a script/executable into the Windows Startup directory.",
    ),
    BehaviorRule(
        rule_id="PER-005",
        title="Local Account Creation / Admin Group Escalation",
        category="persistence",
        severity="high",
        pattern=re.compile(
            r"\bnet(?:\.exe)?\b\s+(?:user\s+\S+\s+\S+\s+/add|localgroup\s+administrators\s+\S+\s+/add)",
            re.IGNORECASE,
        ),
        weight=28.0,
        explanation="Creates a new local user account or adds a user to the Administrators group.",
    ),
    # --- Registry Manipulation ---
    BehaviorRule(
        rule_id="REG-001",
        title="UAC / Security Policy Registry Tampering",
        category="registry",
        severity="high",
        pattern=re.compile(
            r"\breg(?:\.exe)?\b\s+add\b.*(?:EnableLUA|DisableTaskMgr|DisableRegistryTools|DisableCMD|Windows Defender)",
            re.IGNORECASE,
        ),
        weight=26.0,
        explanation="Modifies security policy Registry values (UAC, Task Manager, Defender, or CMD restrictions).",
    ),
    BehaviorRule(
        rule_id="REG-002",
        title="Registry Modification (reg add / delete)",
        category="registry",
        severity="low",
        pattern=re.compile(r"\breg(?:\.exe)?\b\s+(?:add|delete)\b", re.IGNORECASE),
        weight=8.0,
        explanation="Modifies Windows Registry keys; assessed together with target path and script context.",
    ),
    # --- Credential Access ---
    BehaviorRule(
        rule_id="CRD-001",
        title="SAM / SYSTEM / SECURITY Registry Hive Dumping",
        category="credential_access",
        severity="critical",
        pattern=re.compile(
            r"\breg(?:\.exe)?\b\s+save\b.*(?:hklm\\sam|hklm\\system|hklm\\security)",
            re.IGNORECASE,
        ),
        weight=40.0,
        explanation="Exports sensitive credential registry hives (SAM/SYSTEM/SECURITY) for offline extraction.",
    ),
    # --- Process Execution / LOLBins ---
    BehaviorRule(
        rule_id="PRC-001",
        title="Living-off-the-Land Binary Execution",
        category="process_execution",
        severity="medium",
        pattern=re.compile(
            r"\b(?:mshta|wscript|cscript|rundll32|regsvr32|cmstp|installutil|forfiles|pcalua)(?:\.exe)?\b",
            re.IGNORECASE,
        ),
        weight=16.0,
        explanation="Invokes a Windows scripting/proxy binary frequently abused to execute secondary payloads.",
    ),
    BehaviorRule(
        rule_id="PRC-002",
        title="WMIC Process Creation",
        category="process_execution",
        severity="high",
        pattern=re.compile(r"\bwmic(?:\.exe)?\b.*process\s+call\s+create", re.IGNORECASE),
        weight=24.0,
        explanation="Spawns a process via WMI (`wmic process call create`), often used to break parent-child process trees.",
    ),
    BehaviorRule(
        rule_id="PRC-003",
        title="Hidden/Background Process Launch (start /b)",
        category="process_execution",
        severity="low",
        pattern=re.compile(r"\bstart\b.*(?:/b|/min)\b", re.IGNORECASE),
        weight=6.0,
        explanation="Starts a process minimized or without opening a new console window.",
    ),
    # --- File Operations ---
    BehaviorRule(
        rule_id="FIL-001",
        title="Staging Executable/Script in Temp or AppData",
        category="file_ops",
        severity="medium",
        pattern=re.compile(
            r"(?:%(?:TEMP|TMP|APPDATA|LOCALAPPDATA|PROGRAMDATA|PUBLIC)%|\\Users\\Public\\).*\.(?:exe|dll|bat|cmd|ps1|vbs|js|hta|scr)\b",
            re.IGNORECASE,
        ),
        weight=14.0,
        explanation="References an executable or script inside user-writable staging directories (%TEMP%, %APPDATA%, Public).",
    ),
    BehaviorRule(
        rule_id="FIL-002",
        title="Self-Deletion Technique",
        category="file_ops",
        severity="medium",
        pattern=re.compile(r"\b(?:del|erase)\b.*(?:/f|/q).*\"?%~f0\"?", re.IGNORECASE),
        weight=16.0,
        explanation="Script deletes itself (`%~f0`) after execution to remove traces.",
    ),
    BehaviorRule(
        rule_id="FIL-003",
        title="Mass/Recursive Forced File Deletion",
        category="file_ops",
        severity="medium",
        pattern=re.compile(r"\b(?:del|erase)\b.*/s.*/q|\b(?:rd|rmdir)\b.*/s.*/q", re.IGNORECASE),
        weight=10.0,
        explanation="Performs silent recursive deletion of files or folders.",
    ),
    # --- Destructive / Sabotage / Classic Batch Virus Techniques ---
    BehaviorRule(
        rule_id="DST-001",
        title="Fork Bomb / Resource Exhaustion Attack",
        category="process_execution",
        severity="critical",
        pattern=re.compile(r"%0\s*\|\s*%0", re.IGNORECASE),
        weight=45.0,
        explanation="Classic Windows Batch fork bomb (%0|%0) that recursively spawns processes to crash the system.",
    ),
    BehaviorRule(
        rule_id="DST-002",
        title="Destructive System Drive or OS Directory Wipe",
        category="file_ops",
        severity="critical",
        pattern=re.compile(
            r"\bformat\s+[a-z]:.*(?:/q|/y|/autotest)|"
            r"\b(?:del|erase)\b.*(?:/[fqsa].*){2,}(?:c:\\\*|c:\\windows|c:\\system32|%windir%|%systemroot%)|"
            r"\b(?:rd|rmdir)\b.*/s.*/q.*(?:c:\\windows|c:\\system32|%windir%|%systemroot%|c:\\\b)",
            re.IGNORECASE,
        ),
        weight=45.0,
        explanation="Attempts to format a drive or forcibly wipe critical Windows system directories.",
    ),
    BehaviorRule(
        rule_id="DST-003",
        title="Forced System Shutdown or Reboot",
        category="process_execution",
        severity="high",
        pattern=re.compile(
            r"\bshutdown(?:\.exe)?\b.*(?:[-/][srp]\b.*[-/][ft]\b|[-/]t\s+0\b)",
            re.IGNORECASE,
        ),
        weight=22.0,
        explanation="Forces an immediate system shutdown or reboot, frequently used in disruptive Batch malware.",
    ),
    BehaviorRule(
        rule_id="DST-004",
        title="Critical Windows OS Process Termination",
        category="defense_evasion",
        severity="critical",
        pattern=re.compile(
            r"\btaskkill(?:\.exe)?\b.*(?:/im|/f).*(?:explorer\.exe|svchost\.exe|csrss\.exe|wininit\.exe|lsass\.exe|smss\.exe|winlogon\.exe)",
            re.IGNORECASE,
        ),
        weight=38.0,
        explanation="Forcefully kills critical Windows OS processes to freeze the desktop or trigger a crash (BSOD).",
    ),
    BehaviorRule(
        rule_id="DST-005",
        title="File Association / Extension Hijacking",
        category="file_ops",
        severity="high",
        pattern=re.compile(
            r"\bassoc\b\s+\.(?:exe|bat|cmd|com|txt|doc|docx|pdf|jpg|png|mp3|mp4|zip)\s*=|"
            r"\bftype\b\s+(?:exefile|batfile|cmdfile|txtfile)\s*=",
            re.IGNORECASE,
        ),
        weight=30.0,
        explanation="Corrupts or hijacks Windows file extension associations to break executables or user documents.",
    ),
    BehaviorRule(
        rule_id="NET-005",
        title="Windows Hosts File Hijacking or Network Disruption",
        category="network",
        severity="high",
        pattern=re.compile(
            r"\\drivers\\etc\\hosts|\bipconfig(?:\.exe)?\b.*/release\b",
            re.IGNORECASE,
        ),
        weight=24.0,
        explanation="Modifies the Windows DNS hosts file (blocking security sites/redirecting traffic) or drops network leases.",
    ),
    BehaviorRule(
        rule_id="REG-003",
        title="Desktop / Input Sabotage via Registry",
        category="registry",
        severity="high",
        pattern=re.compile(
            r"\breg(?:\.exe)?\b\s+add\b.*(?:SwapMouseButtons|NoRun|NoDesktop|NoControlPanel|DisableChangePassword)",
            re.IGNORECASE,
        ),
        weight=24.0,
        explanation="Modifies Windows Explorer/User Registry keys to sabotage input devices or lock out user controls.",
    ),
    # --- Reconnaissance ---
    BehaviorRule(
        rule_id="REC-001",
        title="System / Network Enumeration Command",
        category="reconnaissance",
        severity="info",
        pattern=re.compile(
            r"\b(?:whoami|systeminfo|ipconfig|netstat|arp|tasklist|quser|nltest|dsquery)\b",
            re.IGNORECASE,
        ),
        weight=3.0,
        explanation="Enumerates host, user, or network state; common in both administration and post-exploitation.",
    ),
]


def analyze_commands_and_behaviors(
    parsed: ParsedBatchScript,
) -> tuple[dict[str, int], list[StaticFinding]]:
    """Run behavior and command detection rules across all parsed lines."""
    cmd_counter: Counter[str] = Counter()
    findings: list[StaticFinding] = []

    # Avoid emitting duplicate low-level generic rules on the exact same line when a specific rule fires
    for line in parsed.lines:
        if line.is_blank or line.is_comment or line.is_label:
            continue

        for cmd in line.commands:
            cmd_counter[cmd] += 1

        target_text = line.deobfuscated
        line_fired_rules: set[str] = set()

        for rule in _RULES:
            # Skip generic PS-004 if a more specific PowerShell rule already matched this line
            if rule.rule_id == "PS-004" and ({"PS-001", "PS-002", "PS-003"} & line_fired_rules):
                continue
            # Skip generic REG-002 if PER-001 or REG-001 already matched this line
            if rule.rule_id == "REG-002" and ({"PER-001", "REG-001"} & line_fired_rules):
                continue

            match = rule.pattern.search(target_text)
            if match:
                line_fired_rules.add(rule.rule_id)
                findings.append(
                    StaticFinding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        category=rule.category,
                        severity=rule.severity,
                        line_number=line.line_number,
                        line_content=line.raw[:260],
                        matched_text=match.group(0)[:120],
                        explanation=rule.explanation,
                        weight=rule.weight,
                    )
                )

    return dict(cmd_counter.most_common(40)), findings
