import csv
import io
import json
import re
from pathlib import Path
from typing import Dict, Any, List, Optional, Tuple
from app.forensic_engine.normalizer import normalize_timestamp

class EvidenceParsingResult:
    def __init__(self):
        self.evidence_type: str = "generic_log"
        self.columns: List[str] = []
        self.total_rows: int = 0
        self.valid_rows: int = 0
        self.invalid_rows: int = 0
        self.earliest_timestamp: Optional[str] = None
        self.latest_timestamp: Optional[str] = None
        self.records: List[Dict[str, Any]] = []
        self.column_mapping: Dict[str, str] = {}

def detect_column_mapping(columns: List[str]) -> Dict[str, str]:
    """
    Intelligently maps heterogeneous log schema column names to standard forensic fields.
    """
    mapping = {
        "timestamp": "",
        "event_type": "",
        "actor": "",
        "target": "",
        "ip_address": "",
        "severity": "",
        "action": ""
    }

    cols_lower = {col.lower().strip(): col for col in columns}

    # Timestamp patterns
    time_patterns = [
        r"^timestamp$", r"^timecreated$", r"^eventtime$", r"^@timestamp$",
        r"^time$", r"^datetime$", r"^date_time$", r"^date$", r"^epoch$"
    ]
    for pattern in time_patterns:
        for cl, original in cols_lower.items():
            if re.search(pattern, cl):
                mapping["timestamp"] = original
                break
        if mapping["timestamp"]:
            break

    # Event Type / Action patterns
    event_patterns = [
        r"^event_type$", r"^eventtype$", r"^event_name$", r"^eventname$",
        r"^eventid$", r"^action$", r"^activity$", r"^event$", r"^operation$",
        r"^command$", r"^signature$"
    ]
    for pattern in event_patterns:
        for cl, original in cols_lower.items():
            if re.search(pattern, cl):
                mapping["event_type"] = original
                break
        if mapping["event_type"]:
            break

    # Actor / User patterns
    actor_patterns = [
        r"^actor$", r"^username$", r"^user$", r"^account$", r"^targetusername$",
        r"^src_user$", r"^sourceuser$", r"^useridentity_username$", r"^identity$", r"^principal$"
    ]
    for pattern in actor_patterns:
        for cl, original in cols_lower.items():
            if re.search(pattern, cl):
                mapping["actor"] = original
                break
        if mapping["actor"]:
            break

    # Target patterns
    target_patterns = [
        r"^target$", r"^destination$", r"^dest_ip$", r"^dst_ip$", r"^computername$",
        r"^hostname$", r"^host$", r"^targetobject$", r"^file_path$", r"^image$", r"^uri$"
    ]
    for pattern in target_patterns:
        for cl, original in cols_lower.items():
            if re.search(pattern, cl):
                mapping["target"] = original
                break
        if mapping["target"]:
            break

    # IP address patterns
    ip_patterns = [
        r"^src_ip$", r"^source_ip$", r"^sourceipaddress$", r"^client_ip$",
        r"^ip_address$", r"^ipaddress$", r"^ip$", r"^remoteip$", r"^sourceip$"
    ]
    for pattern in ip_patterns:
        for cl, original in cols_lower.items():
            if re.search(pattern, cl):
                mapping["ip_address"] = original
                break
        if mapping["ip_address"]:
            break

    # Severity patterns
    severity_patterns = [
        r"^severity$", r"^level$", r"^priority$", r"^log_level$"
    ]
    for pattern in severity_patterns:
        for cl, original in cols_lower.items():
            if re.search(pattern, cl):
                mapping["severity"] = original
                break
        if mapping["severity"]:
            break

    return mapping

def detect_evidence_type(columns: List[str]) -> str:
    """Classifies log source type based on column signatures."""
    cols_joined = " ".join([c.lower() for c in columns])
    if any(k in cols_joined for k in ["commandline", "parentcommandline", "processid", "image"]):
        return "sysmon_process_log"
    if any(k in cols_joined for k in ["logon_type", "failed_login", "auth", "login", "password"]):
        return "authentication_log"
    if any(k in cols_joined for k in ["dst_port", "dest_port", "bytes_sent", "bytes_received", "protocol"]):
        return "network_traffic_log"
    if any(k in cols_joined for k in ["cloudtrail", "useridentity", "eventsource"]):
        return "cloud_audit_log"
    return "general_forensic_csv"

def parse_csv_evidence(file_path: Path) -> EvidenceParsingResult:
    """
    Parses and validates a CSV evidence file, normalizing timestamps and mapping standard attributes.
    """
    result = EvidenceParsingResult()
    
    # Try different encodings safely
    encodings = ["utf-8", "utf-8-sig", "latin-1", "cp1252"]
    content = None
    for enc in encodings:
        try:
            with open(file_path, "r", encoding=enc) as f:
                content = f.read()
            break
        except (UnicodeDecodeError, Exception):
            continue

    if content is None:
        raise ValueError(f"Unable to read {file_path.name} with standard text encodings.")

    f_io = io.StringIO(content)
    try:
        sample = content[:4096]
        dialect = csv.Sniffer().sniff(sample)
    except Exception:
        dialect = csv.excel

    f_io.seek(0)
    reader = csv.DictReader(f_io, dialect=dialect)
    if not reader.fieldnames:
        raise ValueError("CSV evidence does not contain column headers.")

    result.columns = [col.strip() for col in reader.fieldnames if col]
    result.column_mapping = detect_column_mapping(result.columns)
    result.evidence_type = detect_evidence_type(result.columns)

    ts_col = result.column_mapping.get("timestamp")
    event_col = result.column_mapping.get("event_type")
    actor_col = result.column_mapping.get("actor")
    target_col = result.column_mapping.get("target")
    ip_col = result.column_mapping.get("ip_address")
    sev_col = result.column_mapping.get("severity")

    earliest_dt = None
    latest_dt = None

    for row_idx, row in enumerate(reader):
        result.total_rows += 1
        
        # Extract and normalize timestamp
        raw_ts = row.get(ts_col, "") if ts_col else ""
        normalized_dt = normalize_timestamp(raw_ts) if raw_ts else None

        if not normalized_dt:
            # If no timestamp column detected or unparseable, record as invalid
            result.invalid_rows += 1
            continue

        result.valid_rows += 1

        if earliest_dt is None or normalized_dt < earliest_dt:
            earliest_dt = normalized_dt
        if latest_dt is None or normalized_dt > latest_dt:
            latest_dt = normalized_dt

        # Extract mapped values
        actor = row.get(actor_col, "Unknown") if actor_col else "Unknown"
        target = row.get(target_col, "") if target_col else ""
        ip_addr = row.get(ip_col, "") if ip_col else ""
        event_type = row.get(event_col, "Activity") if event_col else "Activity"
        severity = row.get(sev_col, "Info") if sev_col else "Info"

        # Construct descriptive action string
        action_desc = f"{event_type}"
        if actor and actor != "Unknown":
            action_desc += f" by {actor}"
        if target:
            action_desc += f" on {target}"
        if ip_addr:
            action_desc += f" from {ip_addr}"

        # Clean row data for raw_data JSON storage
        clean_row = {k.strip(): v.strip() for k, v in row.items() if k is not None and v is not None}

        record = {
            "timestamp": normalized_dt,
            "raw_timestamp": str(raw_ts),
            "source": result.evidence_type,
            "event_type": str(event_type)[:100],
            "actor": str(actor)[:150],
            "target": str(target)[:255],
            "ip_address": str(ip_addr)[:100],
            "action": action_desc,
            "severity": str(severity)[:50],
            "is_suspicious": False,  # Evaluated by detection rules
            "raw_data": json.dumps(clean_row),
        }
        result.records.append(record)

    if earliest_dt:
        result.earliest_timestamp = earliest_dt.isoformat()
    if latest_dt:
        result.latest_timestamp = latest_dt.isoformat()

    return result
