"""Token-cost estimation per answer (T14.5.4).

Local Ollama is always free -- no ``Settings`` field could ever make it otherwise, so this
always returns a zero estimate; kept as its own helper (``provider``/token-count shaped
signature) for a future priced provider to extend without changing call sites.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from rag_app.config import Settings


@dataclass(frozen=True)
class CostEstimate:
    amount: float
    currency: str


def estimate_cost(
    provider: str, prompt_tokens: int, completion_tokens: int, settings: Settings
) -> CostEstimate:
    """``amount`` is always ``0.0`` -- every supported provider (``"ollama"``) is local and
    free, never a pricing question."""
    del provider, prompt_tokens, completion_tokens
    return CostEstimate(amount=0.0, currency=settings.cost_currency)
