"""
MITRE Mapper Agent.

Stage 4 in the PhishScope AI multi-agent investigation pipeline:
- Maps accumulated IndicatorSignals in `context.signals` to MITRE ATT&CK techniques.
- Validates candidate techniques against an in-memory ATT&CK index.
- Populates `context.mitre_mappings` with valid MitreMapping objects.
- Preserves context and deduplicates mappings.
- Logs warnings for unmapped signals.
- Handles empty signals and missing/empty ATT&CK data gracefully.
"""

from __future__ import annotations

import logging
from typing import Any

from agents.base import BaseAgent
from agents.context import InvestigationContext
from mitre.mapper import SIGNAL_TO_TECHNIQUES, map_signals

logger = logging.getLogger(__name__)


class MitreMapperAgent(BaseAgent):
    """
    MITRE Mapper Agent responsible for evidence-backed ATT&CK technique mapping.

    Pure function agent: no side effects, no live network calls, deterministic.
    """

    name: str = "MitreMapperAgent"

    def __init__(self, attack_data: dict[str, dict[str, Any]] | None = None) -> None:
        """
        Initialize the agent with an in-memory ATT&CK index.

        Args:
            attack_data: Dictionary mapping technique_id -> {name, tactic, ...}.
                         Defaults to empty dict if None.
        """
        self.attack_data: dict[str, dict[str, Any]] = attack_data if attack_data is not None else {}

    def run(self, context: InvestigationContext) -> InvestigationContext:
        """
        Map context.signals to ATT&CK technique IDs and populate context.mitre_mappings.

        Args:
            context: Current investigation context containing signals.

        Returns:
            Updated investigation context with mitre_mappings populated.
        """
        if not context.signals:
            return context

        if not self.attack_data:
            logger.warning(
                "ATT&CK dataset index is empty or unavailable; no mappings will be produced."
            )
            return context

        # Check for signals without any technique definitions in static map
        for sig in context.signals:
            if sig.id not in SIGNAL_TO_TECHNIQUES:
                logger.warning("No MITRE ATT&CK mapping definition for signal '%s'", sig.id)

        # Generate validated mappings, passing whether context has extracted_email
        is_email_context = context.extracted_email is not None
        new_mappings = map_signals(
            context.signals,
            self.attack_data,
            is_email_context=is_email_context,
        )

        # Deduplicate with any existing mitre_mappings on context
        existing_keys = {(m.technique_id, m.evidence) for m in context.mitre_mappings}
        for mapping in new_mappings:
            key = (mapping.technique_id, mapping.evidence)
            if key not in existing_keys:
                context.mitre_mappings.append(mapping)
                existing_keys.add(key)

        return context
