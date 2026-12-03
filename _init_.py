from typing import List, Any
from app.forensic_engine.rules.base import BaseRule, ForensicFinding
from app.forensic_engine.rules.brute_force import BruteForceRule
from app.forensic_engine.rules.impossible_travel import ImpossibleTravelRule
from app.forensic_engine.rules.suspicious_exec import SuspiciousExecutionRule
from app.forensic_engine.rules.privilege_escalation import PrivilegeEscalationRule
from app.forensic_engine.rules.persistence import PersistenceRule
from app.forensic_engine.rules.data_exfiltration import DataExfiltrationRule
from app.forensic_engine.rules.lateral_movement import LateralMovementRule
from app.forensic_engine.rules.media_tamper import MediaTamperRule

ACTIVE_RULES: List[BaseRule] = [
    BruteForceRule(),
    ImpossibleTravelRule(),
    SuspiciousExecutionRule(),
    PrivilegeEscalationRule(),
    PersistenceRule(),
    DataExfiltrationRule(),
    LateralMovementRule(),
    MediaTamperRule(),
]

def run_detection_pipeline(events: List[Any]) -> List[ForensicFinding]:
    """
    Executes the full suite of forensic detection rules over the chronological events list.
    """
    all_findings: List[ForensicFinding] = []
    # Sort events chronologically to ensure accurate temporal rules
    sorted_events = sorted(events, key=lambda x: x.timestamp)

    for rule in ACTIVE_RULES:
        try:
            findings = rule.evaluate(sorted_events)
            all_findings.extend(findings)
        except Exception as e:
            # Defensive execution: log error and continue other rules
            print(f"[ERROR] Rule {rule.rule_id} failed: {e}")

    return all_findings

__all__ = [
    "BaseRule",
    "ForensicFinding",
    "BruteForceRule",
    "ImpossibleTravelRule",
    "SuspiciousExecutionRule",
    "PrivilegeEscalationRule",
    "PersistenceRule",
    "DataExfiltrationRule",
    "LateralMovementRule",
    "run_detection_pipeline",
]
