"""
Base agent interface for PhishScope AI multi-agent investigation pipeline.

All pipeline agents inherit from BaseAgent and implement the `run` method.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from agents.context import InvestigationContext


class BaseAgent(ABC):
    """
    Abstract base class for all investigation agents.

    Each agent is stateless across runs, receives an InvestigationContext,
    enriches or processes it, and returns the updated InvestigationContext.
    """

    name: str

    @abstractmethod
    def run(self, context: InvestigationContext) -> InvestigationContext:
        """
        Execute the agent's stage in the investigation pipeline.

        Args:
            context: Current investigation context.

        Returns:
            Updated investigation context.
        """
