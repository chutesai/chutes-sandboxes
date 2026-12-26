"""Reward parsing to micro-units (SL-05).

Harbor: ``reward.json`` before ``reward.txt`` (``hb:verifier/verifier.py:257-266``), converted to
integer micro-units by exact decimal arithmetic with half-even rounding. The primary reward is
the ``reward`` key; a mapping without it cannot be ``completed``. A primary reward of
exactly -1 is a verifier failure, never a score (``verifier_failure``).
"""

from __future__ import annotations

import json
from decimal import (
    MAX_EMAX,
    MIN_EMIN,
    ROUND_HALF_EVEN,
    Context,
    Decimal,
    DecimalException,
    DivisionByZero,
    InvalidOperation,
    Overflow,
)
from typing import Any

# Harbor's reward files, in its order.
REWARD_NAMES = ("reward.json", "reward.txt")
HARBOR_PARSER = "chutes_sandboxes.rewards:harbor_reward_file@1"
# Rewards outside a signed 63-bit micro range are refused (the API cannot store them).
_MAX_MICROS = 2**63 - 1


class RewardParseError(ValueError):
    """The reward bytes cannot give integer micro-units."""


def to_micros(value: Decimal | int | float | str) -> int:
    """Exact decimal conversion to integer micro-units, half-even, rounded once.

    The API's rule: the scaling by 10^6 runs in a local
    context with precision = the input's digits + 32 and an unbounded exponent range, never in
    the ambient 28-digit one (which rounds a long decimal before the half-even step), so the API
    and this package agree on every input."""
    if isinstance(value, bool):
        raise RewardParseError("boolean reward")
    try:
        dec = value if isinstance(value, Decimal) else Decimal(str(value))
    except InvalidOperation as exc:
        raise RewardParseError("not a decimal number") from exc
    if not dec.is_finite():
        raise RewardParseError("non-finite reward")
    # Refuse magnitudes beyond the micro range before any arithmetic, and turn every decimal
    # arithmetic signal into a parse error (1e1000 must not escape as
    # InvalidOperation from quantize).
    if not dec.is_zero() and dec.adjusted() > 18:
        raise RewardParseError("reward out of range")
    exact = Context(
        prec=len(dec.as_tuple().digits) + 32,
        rounding=ROUND_HALF_EVEN,
        Emin=MIN_EMIN,
        Emax=MAX_EMAX,
        traps=[InvalidOperation, Overflow, DivisionByZero],
    )
    try:
        scaled = dec.scaleb(6, context=exact)
        micros = int(scaled.quantize(Decimal(1), rounding=ROUND_HALF_EVEN, context=exact))
    except DecimalException as exc:
        raise RewardParseError("reward out of range") from exc
    if abs(micros) > _MAX_MICROS:
        raise RewardParseError("reward out of range")
    return micros


def _no_constants(name: str) -> Any:
    raise RewardParseError(f"non-finite JSON constant {name}")


def parse_reward_json(data: bytes) -> dict[str, int]:
    """Parse ``reward.json`` bytes to ``{key: micros}``. A scalar or non-numeric value fails."""
    if not data:
        raise RewardParseError("empty reward.json")
    try:
        parsed = json.loads(
            data.decode("utf-8"),
            parse_float=Decimal,
            parse_int=Decimal,
            parse_constant=_no_constants,
        )
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        # A deeply nested document raises RecursionError: a parse failure, never a crash of
        # the caller.
        if isinstance(exc, RewardParseError):
            raise
        raise RewardParseError("reward.json is not valid JSON") from exc
    if not isinstance(parsed, dict):
        raise RewardParseError("reward.json is not a mapping")
    out: dict[str, int] = {}
    for key, value in parsed.items():
        if isinstance(value, bool) or not isinstance(value, Decimal):
            raise RewardParseError(f"non-numeric reward for key {key!r}")
        out[key] = to_micros(value)
    return out


def parse_reward_text(data: bytes) -> dict[str, int]:
    """Parse ``reward.txt`` bytes (Harbor reads ``float(text)``) to ``{"reward": micros}``."""
    if not data:
        raise RewardParseError("empty reward.txt")
    try:
        text = data.decode("utf-8").strip()
    except UnicodeDecodeError as exc:
        raise RewardParseError("reward.txt is not UTF-8") from exc
    if not text or text.lower().lstrip("+-") in {"inf", "infinity", "nan"}:
        raise RewardParseError("non-finite or empty reward.txt")
    return {"reward": to_micros(text)}


def parse_harbor_reward(name: str, data: bytes) -> dict[str, int]:
    """Parse the bound Harbor reward file by its name (``reward.json`` or ``reward.txt``)."""
    if name == "reward.json":
        return parse_reward_json(data)
    if name == "reward.txt":
        return parse_reward_text(data)
    raise RewardParseError(f"not a reward file: {name!r}")


def primary_reward(rewards_micros: dict[str, int]) -> int:
    """The scalar primary reward (``reward`` key); a mapping without it fails."""
    if "reward" not in rewards_micros:
        raise RewardParseError("reward mapping has no 'reward' key")
    return rewards_micros["reward"]


# A Harbor verifier's infrastructure-failure value (DeepSWE v1.1 writes ``-1`` to reward.txt when
# its grading could not run; upstream leaves such trials out): a primary reward of exactly -1 is a
# verifier failure, never a score. The runner's claim, the API's re-derivation
# and the offline check treat it alike.
VERIFIER_FAILURE_MICROS = -1_000_000
VERIFIER_FAILURE_MESSAGE = "the verifier reported that its grading could not run (reward -1)"


def verifier_failure(reward_micros: int | None) -> bool:
    """Whether a primary reward is the verifier's failure value (``VERIFIER_FAILURE_MICROS``)."""
    return type(reward_micros) is int and reward_micros == VERIFIER_FAILURE_MICROS
