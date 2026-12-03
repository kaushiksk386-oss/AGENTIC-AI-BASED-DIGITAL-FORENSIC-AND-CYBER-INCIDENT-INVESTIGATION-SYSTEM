from collections import defaultdict
from datetime import timedelta
from typing import List, Any
import json
from app.forensic_engine.rules.base import BaseRule, ForensicFinding

class BruteForceRule(BaseRule):
    rule_id = "DET-001-AUTH-BRUTEFORCE"
    name = "Credential Brute Force / Password Spraying"
    description = "Detects rapid failed authentication attempts followed by potential compromise."
    severity = "High"
    mitre_attack_id = "T1110.001"
    mitre_tactic = "Credential Access"

    def evaluate(self, events: List[Any]) -> List[ForensicFinding]:
        findings = []
        # Group failed attempts by IP and by Actor
        ip_failures = defaultdict(list)
        actor_failures = defaultdict(list)
        
        failure_keywords = ["fail", "invalid", "bad password", "4625", "logonfailure", "error", "denied"]
        success_keywords = ["success", "4624", "logonsuccess", "accepted", "authenticated"]

        for ev in events:
            ev_text = f"{ev.event_type} {ev.action} {ev.raw_data}".lower()
            is_failure = any(k in ev_text for k in failure_keywords) and not any(k in ev_text for k in success_keywords)
            
            if is_failure:
                if ev.ip_address:
                    ip_failures[ev.ip_address].append(ev)
                if ev.actor and ev.actor != "Unknown":
                    actor_failures[ev.actor].append(ev)

        # Check IP-based threshold: >= 4 failures within 10 minutes
        for ip, fail_list in ip_failures.items():
            if len(fail_list) >= 4:
                fail_list.sort(key=lambda x: x.timestamp)
                # Check sliding time window
                for i in range(len(fail_list) - 3):
                    window = fail_list[i + 3].timestamp - fail_list[i].timestamp
                    if window <= timedelta(minutes=10):
                        event_ids = [e.id for e in fail_list]
                        evidence_ids = list(set(e.evidence_id for e in fail_list if e.evidence_id))
                        targeted_actors = list(set(e.actor for e in fail_list if e.actor))

                        # Check if subsequent success exists from this IP
                        succeeded = False
                        for ev in events:
                            if ev.ip_address == ip and ev.timestamp > fail_list[i].timestamp:
                                ev_text = f"{ev.event_type} {ev.action} {ev.raw_data}".lower()
                                if any(k in ev_text for k in success_keywords):
                                    succeeded = True
                                    event_ids.append(ev.id)
                                    break

                        severity = "Critical" if succeeded else "High"
                        summary_msg = f"Detected {len(fail_list)} failed authentication attempts from IP {ip} within {window.total_seconds() / 60:.1f} minutes."
                        if succeeded:
                            summary_msg += " CRITICAL: A successful logon was subsequently observed from this attacking IP."

                        findings.append(
                            ForensicFinding(
                                rule_id=self.rule_id,
                                title=f"Authentication Brute Force from {ip}",
                                description=summary_msg,
                                severity=severity,
                                confidence=0.95 if succeeded else 0.88,
                                mitre_attack_id=self.mitre_attack_id,
                                mitre_tactic=self.mitre_tactic,
                                evidence_ids=evidence_ids,
                                timeline_event_ids=event_ids,
                                indicators={
                                    "source_ip": ip,
                                    "targeted_accounts": targeted_actors,
                                    "failure_count": len(fail_list),
                                    "subsequent_success": succeeded,
                                },
                                is_confirmed=True,
                                remediation_recommendation=f"Block source IP {ip} at network perimeter / firewall. Force immediate password reset for targeted accounts: {', '.join(targeted_actors)}.",
                            )
                        )
                        break

        return findings
