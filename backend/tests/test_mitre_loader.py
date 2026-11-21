"""
Unit tests for MITRE ATT&CK STIX bundle loader (Task 18).
"""

from __future__ import annotations

import json
from pathlib import Path

from mitre.loader import load_attack_data


def test_load_attack_data_file_not_found(tmp_path: Path):
    """Confirm missing file returns empty dict gracefully."""
    non_existent = tmp_path / "does_not_exist.json"
    result = load_attack_data(non_existent)
    assert result == {}


def test_load_attack_data_malformed_json(tmp_path: Path):
    """Confirm invalid JSON returns empty dict gracefully without raising."""
    bad_json = tmp_path / "malformed.json"
    bad_json.write_text("{ incomplete json: ...", encoding="utf-8")
    result = load_attack_data(bad_json)
    assert result == {}


def test_load_attack_data_empty_bundle(tmp_path: Path):
    """Confirm bundle with empty objects list returns empty dict."""
    bundle_file = tmp_path / "empty_bundle.json"
    bundle_file.write_text(
        json.dumps({"type": "bundle", "id": "bundle--1", "objects": []}), encoding="utf-8"
    )
    result = load_attack_data(bundle_file)
    assert result == {}


def test_load_attack_data_invalid_root_structure(tmp_path: Path):
    """Confirm non-dict or missing 'objects' list returns empty dict."""
    bundle_file = tmp_path / "not_dict.json"
    bundle_file.write_text(json.dumps(["not", "a", "dict"]), encoding="utf-8")
    assert load_attack_data(bundle_file) == {}

    bundle_file2 = tmp_path / "no_objects.json"
    bundle_file2.write_text(json.dumps({"type": "bundle"}), encoding="utf-8")
    assert load_attack_data(bundle_file2) == {}


def test_load_attack_data_valid_stix_bundle(tmp_path: Path):
    """Confirm valid STIX bundle extracts attack-pattern techniques and metadata."""
    sample_bundle = {
        "type": "bundle",
        "id": "bundle--00000000-0000-0000-0000-000000000000",
        "objects": [
            {
                "type": "attack-pattern",
                "id": "attack-pattern--1",
                "name": "Spearphishing Link",
                "description": "Adversaries may send spearphishing emails with malicious links.",
                "kill_chain_phases": [
                    {"kill_chain_name": "mitre-attack", "phase_name": "initial-access"}
                ],
                "external_references": [
                    {
                        "source_name": "mitre-attack",
                        "external_id": "T1566.002",
                        "url": "https://attack.mitre.org/techniques/T1566/002",
                    }
                ],
            },
            {
                "type": "attack-pattern",
                "id": "attack-pattern--2",
                "name": "Masquerading: Match Legitimate Name or Location",
                "description": "Adversaries may match or approximate legitimate names.",
                "kill_chain_phases": [
                    {"kill_chain_name": "mitre-attack", "phase_name": "defense-evasion"}
                ],
                "external_references": [
                    {
                        "source_name": "mitre-attack",
                        "external_id": "T1036.005",
                        "url": "https://attack.mitre.org/techniques/T1036/005",
                    }
                ],
            },
        ],
    }

    bundle_path = tmp_path / "enterprise_attack.json"
    bundle_path.write_text(json.dumps(sample_bundle), encoding="utf-8")

    result = load_attack_data(bundle_path)

    assert "T1566.002" in result
    assert result["T1566.002"] == {
        "name": "Spearphishing Link",
        "tactic": "Initial Access",
        "description": "Adversaries may send spearphishing emails with malicious links.",
    }

    assert "T1036.005" in result
    assert result["T1036.005"] == {
        "name": "Masquerading: Match Legitimate Name or Location",
        "tactic": "Defense Evasion",
        "description": "Adversaries may match or approximate legitimate names.",
    }


def test_load_attack_data_filters_non_attack_patterns(tmp_path: Path):
    """Confirm non attack-pattern objects (malware, course-of-action, identity) are excluded."""
    bundle = {
        "type": "bundle",
        "objects": [
            {
                "type": "malware",
                "name": "EvilTool",
                "external_references": [{"source_name": "mitre-attack", "external_id": "S0001"}],
            },
            {
                "type": "course-of-action",
                "name": "Mitigation",
                "external_references": [{"source_name": "mitre-attack", "external_id": "M1001"}],
            },
            {
                "type": "identity",
                "name": "MITRE",
            },
            {
                "type": "attack-pattern",
                "name": "Valid Technique",
                "description": "Valid pattern.",
                "external_references": [{"source_name": "mitre-attack", "external_id": "T9999"}],
            },
        ],
    }
    path = tmp_path / "bundle_with_mixed_objects.json"
    path.write_text(json.dumps(bundle), encoding="utf-8")

    result = load_attack_data(path)
    assert set(result.keys()) == {"T9999"}


def test_load_attack_data_skips_revoked_and_deprecated(tmp_path: Path):
    """Confirm revoked or deprecated attack-patterns are omitted."""
    bundle = {
        "type": "bundle",
        "objects": [
            {
                "type": "attack-pattern",
                "name": "Revoked Technique",
                "revoked": True,
                "external_references": [{"source_name": "mitre-attack", "external_id": "T1000"}],
            },
            {
                "type": "attack-pattern",
                "name": "Deprecated Technique",
                "x_mitre_deprecated": True,
                "external_references": [{"source_name": "mitre-attack", "external_id": "T2000"}],
            },
            {
                "type": "attack-pattern",
                "name": "Active Technique",
                "external_references": [{"source_name": "mitre-attack", "external_id": "T3000"}],
            },
        ],
    }
    path = tmp_path / "bundle_revoked.json"
    path.write_text(json.dumps(bundle), encoding="utf-8")

    result = load_attack_data(path)
    assert set(result.keys()) == {"T3000"}


def test_load_attack_data_missing_mitre_attack_source_ref(tmp_path: Path):
    """Confirm objects without 'mitre-attack' external_references source are excluded."""
    bundle = {
        "type": "bundle",
        "objects": [
            {
                "type": "attack-pattern",
                "name": "Third Party Pattern",
                "external_references": [{"source_name": "cve", "external_id": "CVE-2024-0001"}],
            },
            {
                "type": "attack-pattern",
                "name": "No External References",
            },
        ],
    }
    path = tmp_path / "bundle_no_ref.json"
    path.write_text(json.dumps(bundle), encoding="utf-8")

    result = load_attack_data(path)
    assert result == {}
