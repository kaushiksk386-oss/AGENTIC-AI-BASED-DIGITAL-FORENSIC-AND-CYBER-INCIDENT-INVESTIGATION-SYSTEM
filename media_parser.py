import os
import json
import re
from pathlib import Path
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Tuple

from PIL import Image, ExifTags
import mutagen

from app.forensic_engine.normalizer import normalize_timestamp
from app.forensic_engine.parser import EvidenceParsingResult

IMAGE_EXTENSIONS = {".jpg", ".jpeg", ".png", ".webp", ".bmp", ".tiff"}
VIDEO_EXTENSIONS = {".mp4", ".mov", ".mkv", ".avi", ".webm"}

TAMPER_SOFTWARE_PATTERNS = [
    r"photoshop", r"lightroom", r"gimp", r"snapseed", r"canva",
    r"facetune", r"paint\.net", r"pixelmator", r"vsco", r"premiere",
    r"final\s*cut", r"capcut", r"davinci", r"handbrake"
]

def _convert_dms_to_decimal(dms_tuple, ref: str) -> Optional[float]:
    """Converts EXIF degrees, minutes, seconds tuple to decimal degrees."""
    try:
        def to_float(val):
            if isinstance(val, (int, float)):
                return float(val)
            if hasattr(val, "numerator") and hasattr(val, "denominator"):
                return float(val.numerator) / float(val.denominator) if val.denominator != 0 else 0.0
            if isinstance(val, tuple) and len(val) == 2:
                return float(val[0]) / float(val[1]) if val[1] != 0 else 0.0
            return float(val)

        d = to_float(dms_tuple[0])
        m = to_float(dms_tuple[1])
        s = to_float(dms_tuple[2])
        dec = d + (m / 60.0) + (s / 3600.0)
        if ref in ("S", "W"):
            dec = -dec
        return round(dec, 6)
    except Exception:
        return None

def extract_image_forensics(file_path: Path) -> Dict[str, Any]:
    """Extracts resolution, EXIF tags, GPS coordinates, and tamper indicators from an image."""
    metadata = {
        "media_type": "image",
        "format": "",
        "width": 0,
        "height": 0,
        "color_mode": "",
        "camera_make": "Unknown",
        "camera_model": "Unknown",
        "software": "None",
        "capture_time": None,
        "gps": None,
        "maps_url": None,
        "tamper_detected": False,
        "tamper_indicators": [],
        "exif_raw": {}
    }

    try:
        with Image.open(file_path) as img:
            metadata["format"] = img.format or file_path.suffix.upper().replace(".", "")
            metadata["width"], metadata["height"] = img.size
            metadata["color_mode"] = img.mode

            # Extract EXIF
            exif_data = img._getexif() if hasattr(img, "_getexif") and img._getexif() else {}
            if not exif_data and hasattr(img, "getexif"):
                exif_data = img.getexif()

            if exif_data:
                gps_info_raw = None
                for tag_id, value in exif_data.items():
                    tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
                    
                    if tag_name == "Make":
                        metadata["camera_make"] = str(value).strip()
                    elif tag_name == "Model":
                        metadata["camera_model"] = str(value).strip()
                    elif tag_name == "Software":
                        metadata["software"] = str(value).strip()
                    elif tag_name in ("DateTimeOriginal", "DateTimeDigitized", "DateTime"):
                        if not metadata["capture_time"]:
                            metadata["capture_time"] = str(value).strip()
                    elif tag_name == "GPSInfo":
                        gps_info_raw = value
                    
                    # Store safe representation in raw
                    if not isinstance(value, bytes):
                        metadata["exif_raw"][tag_name] = str(value)

                # Decode GPS if available
                if gps_info_raw and isinstance(gps_info_raw, dict):
                    gps_tags = {}
                    for k, v in gps_info_raw.items():
                        subtag = ExifTags.GPSTAGS.get(k, str(k))
                        gps_tags[subtag] = v

                    lat_dms = gps_tags.get("GPSLatitude")
                    lat_ref = gps_tags.get("GPSLatitudeRef", "N")
                    lon_dms = gps_tags.get("GPSLongitude")
                    lon_ref = gps_tags.get("GPSLongitudeRef", "E")

                    if lat_dms and lon_dms:
                        lat_dec = _convert_dms_to_decimal(lat_dms, lat_ref)
                        lon_dec = _convert_dms_to_decimal(lon_dms, lon_ref)
                        if lat_dec is not None and lon_dec is not None:
                            metadata["gps"] = {"latitude": lat_dec, "longitude": lon_dec}
                            metadata["maps_url"] = f"https://www.google.com/maps?q={lat_dec},{lon_dec}"
    except Exception as e:
        metadata["tamper_indicators"].append(f"Image read notice: {str(e)}")

    # Tamper Analysis
    software_str = metadata["software"].lower()
    for pat in TAMPER_SOFTWARE_PATTERNS:
        if re.search(pat, software_str):
            metadata["tamper_detected"] = True
            metadata["tamper_indicators"].append(f"Artifact created or modified by editing suite: '{metadata['software']}'")
            break

    return metadata

def extract_video_forensics(file_path: Path) -> Dict[str, Any]:
    """Extracts duration, container tags, codecs, and creation stamps from a video artifact."""
    metadata = {
        "media_type": "video",
        "format": file_path.suffix.upper().replace(".", ""),
        "duration_seconds": 0.0,
        "bitrate": 0,
        "creation_time": None,
        "encoder_software": "None",
        "gps": None,
        "maps_url": None,
        "tamper_detected": False,
        "tamper_indicators": [],
        "tags_raw": {}
    }

    try:
        media = mutagen.File(file_path)
        if media is not None:
            if hasattr(media, "info") and media.info:
                metadata["duration_seconds"] = round(getattr(media.info, "length", 0.0), 2)
                metadata["bitrate"] = getattr(media.info, "bitrate", 0)

            if hasattr(media, "tags") and media.tags:
                for k, v in media.tags.items():
                    val_str = str(v[0] if isinstance(v, list) and v else v)
                    metadata["tags_raw"][str(k)] = val_str

                    if k in ("\xa9day", "creation_time", "date"):
                        if not metadata["creation_time"]:
                            metadata["creation_time"] = val_str
                    elif k in ("\xa9too", "encoder", "software"):
                        metadata["encoder_software"] = val_str
                    elif k in ("\xa9xyz", "@xyz"):
                        # ISO 6709 coordinate string e.g. +48.8584+002.2945/
                        m = re.match(r"([+-]\d+\.?\d*)([+-]\d+\.?\d*)", val_str)
                        if m:
                            lat = float(m.group(1))
                            lon = float(m.group(2))
                            metadata["gps"] = {"latitude": lat, "longitude": lon}
                            metadata["maps_url"] = f"https://www.google.com/maps?q={lat},{lon}"
    except Exception as e:
        metadata["tamper_indicators"].append(f"Video parser notice: {str(e)}")

    # Check for video re-encoding / editing software
    encoder_str = metadata["encoder_software"].lower()
    for pat in TAMPER_SOFTWARE_PATTERNS:
        if re.search(pat, encoder_str):
            metadata["tamper_detected"] = True
            metadata["tamper_indicators"].append(f"Video encoded or edited with: '{metadata['encoder_software']}'")
            break

    return metadata

def parse_media_evidence(file_path: Path) -> EvidenceParsingResult:
    """
    Parses an image or short video file, extracting EXIF/container metadata,
    tamper evidence, and constructing chronological timeline records.
    """
    ext = file_path.suffix.lower()
    is_image = ext in IMAGE_EXTENSIONS
    is_video = ext in VIDEO_EXTENSIONS

    if not (is_image or is_video):
        raise ValueError(f"Unsupported media format: {ext}")

    result = EvidenceParsingResult()
    result.total_rows = 1
    result.valid_rows = 1
    result.columns = ["Timestamp", "MediaType", "Dimensions", "Device", "Location", "Software", "TamperStatus"]

    if is_image:
        meta = extract_image_forensics(file_path)
        result.evidence_type = "image_forensic_artifact"
    else:
        meta = extract_video_forensics(file_path)
        result.evidence_type = "video_forensic_artifact"

    # Determine timestamp: EXIF capture time -> File modification time fallback
    raw_ts = meta.get("capture_time") or meta.get("creation_time")
    norm_dt = normalize_timestamp(raw_ts) if raw_ts else None

    if not norm_dt:
        file_mtime = file_path.stat().st_mtime
        norm_dt = datetime.fromtimestamp(file_mtime, tz=timezone.utc).replace(tzinfo=None)
        raw_ts = norm_dt.isoformat() + " (File MTime)"

    result.earliest_timestamp = norm_dt.isoformat()
    result.latest_timestamp = norm_dt.isoformat()

    # Build actor and target
    device_info = meta.get("camera_model") if is_image else meta.get("encoder_software")
    if not device_info or device_info == "Unknown" or device_info == "None":
        device_info = f"{meta.get('camera_make', '')} Device".strip() or "Digital Media Device"

    event_type = "PhotoEvidence" if is_image else "VideoEvidence"
    gps = meta.get("gps")
    gps_str = f"at GPS ({gps['latitude']}, {gps['longitude']})" if gps else "without embedded GPS"

    action = (
        f"{'Photo' if is_image else 'Video recording'} captured by {device_info} {gps_str}. "
        f"Specs: {meta.get('width', 0)}x{meta.get('height', 0)}" if is_image else 
        f"{'Photo' if is_image else 'Video recording'} captured by {device_info} {gps_str}. "
        f"Duration: {meta.get('duration_seconds', 0)}s"
    )

    if meta.get("tamper_detected"):
        action += f" [TAMPER WARNING: {'; '.join(meta.get('tamper_indicators', []))}]"

    severity = "High" if meta.get("tamper_detected") else "Info"

    record = {
        "timestamp": norm_dt,
        "raw_timestamp": str(raw_ts),
        "source": meta["media_type"],
        "event_type": event_type,
        "actor": device_info[:150],
        "target": file_path.name[:255],
        "ip_address": "",
        "action": action,
        "severity": severity,
        "is_suspicious": meta.get("tamper_detected", False),
        "raw_data": json.dumps(meta),
    }

    result.records.append(record)
    result.column_mapping = {
        "timestamp": "Timestamp",
        "event_type": "MediaType",
        "actor": "Device",
        "target": "Target",
        "action": "Action",
        "severity": "TamperStatus"
    }

    return result
