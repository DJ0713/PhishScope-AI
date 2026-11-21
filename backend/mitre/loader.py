"""
MITRE ATT&CK STIX bundle loader.

Loads and indexes enterprise technique patterns from local ATT&CK STIX bundle JSON files.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


def load_attack_data(path: Path | str) -> dict[str, dict[str, Any]]:
    """
    Parse a local MITRE ATT&CK Enterprise STIX JSON bundle and build a technique index.

    Indexes only objects where:
    - type == "attack-pattern"
    - An external reference with source_name == "mitre-attack" provides an external_id
      (e.g. T1566.002)
    - Not revoked (revoked is not True)
    - Not deprecated (x_mitre_deprecated is not True)

    Args:
        path: Path to the STIX JSON bundle file.

    Returns:
        A dictionary mapping technique_id (str) -> {
            "name": str,
            "tactic": str,
            "description": str,
        }
        Returns an empty dict if the file is not found, cannot be read, or contains malformed JSON.
    """
    file_path = Path(path)

    if not file_path.is_file():
        logger.warning("ATT&CK bundle file not found at %s. Returning empty index.", file_path)
        return {}

    try:
        content = file_path.read_text(encoding="utf-8")
        data = json.loads(content)
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        logger.warning(
            "Failed to read or parse ATT&CK bundle at %s: %s. Returning empty index.",
            file_path,
            exc,
        )
        return {}

    if not isinstance(data, dict):
        logger.warning(
            "ATT&CK bundle root at %s is not a JSON object. Returning empty index.",
            file_path,
        )
        return {}

    objects = data.get("objects")
    if not isinstance(objects, list):
        logger.warning(
            "ATT&CK bundle at %s has missing or non-list 'objects' field. Returning empty index.",
            file_path,
        )
        return {}

    index: dict[str, dict[str, Any]] = {}

    for obj in objects:
        if not isinstance(obj, dict):
            continue

        # Cover only attack-pattern objects
        if obj.get("type") != "attack-pattern":
            continue

        # Skip revoked or deprecated objects if marked
        if obj.get("revoked") is True or obj.get("x_mitre_deprecated") is True:
            continue

        # Extract external reference with source_name == "mitre-attack"
        external_references = obj.get("external_references")
        if not isinstance(external_references, list):
            continue

        technique_id: str | None = None
        for ref in external_references:
            if isinstance(ref, dict) and ref.get("source_name") == "mitre-attack":
                external_id = ref.get("external_id")
                if isinstance(external_id, str) and external_id.strip():
                    technique_id = external_id.strip()
                    break

        if not technique_id:
            continue

        name = obj.get("name", "Unknown Technique")
        description = obj.get("description", "")

        # Extract tactic from kill_chain_phases if present
        tactic = "Initial Access"
        kill_chain_phases = obj.get("kill_chain_phases")
        if isinstance(kill_chain_phases, list) and kill_chain_phases:
            first_phase = kill_chain_phases[0]
            if isinstance(first_phase, dict):
                phase_name = first_phase.get("phase_name")
                if isinstance(phase_name, str) and phase_name.strip():
                    # Format e.g. "initial-access" -> "Initial Access"
                    tactic = phase_name.replace("-", " ").replace("_", " ").title()

        index[technique_id] = {
            "name": str(name),
            "tactic": str(tactic),
            "description": str(description),
        }

    return index
