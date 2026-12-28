"""chutes_sandboxes: attested CPU sandboxes, from Python, Harbor and verifiers.

``Sandbox`` is the short way in: ``with Sandbox("python:3.12-slim") as sandbox: ...``.
"""

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from chutes_sandboxes.sandbox import Sandbox

__version__ = "0.8.13"
__all__ = ["Sandbox"]


def __getattr__(name: str) -> Any:
    """``Sandbox`` is imported at its first use, so the package's other modules load without it."""
    if name == "Sandbox":
        from chutes_sandboxes.sandbox import Sandbox

        return Sandbox
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted({*globals(), *__all__})
