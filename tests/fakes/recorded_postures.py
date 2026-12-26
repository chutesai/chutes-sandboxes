"""The recorded session vectors' postures.

The sandbox runtime's golden vectors and the exports built from them were signed with stand-in
values: five capabilities or the ten standard ones, and digests of no real seccomp file. The runner
and the verifier take only a profile's exact values, so the suites that replay those vectors admit
the recorded pairs beside them (``admit``; the fixture ``_recorded_postures`` of
``tests/conftest.py``). A suite about the posture itself carries the marker ``exact_posture`` and
gets none of this, and a named profile never takes a recorded value. ``CHILD_POSTURES`` does the
same in a child process.
"""

from pathlib import Path
from typing import Any

FIVE_CAPABILITIES = ["CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FOWNER", "CAP_SETGID", "CAP_SETUID"]
WORKLOAD_SHA256 = "1097b2691713d4bc6e0f676433cae64216ad6fa16c6d8aef1decdffeb9810a13"
RUNNER_SHA256 = "a30e7ff9ecc52a6f6df614166136e64a3e9f68e35a4ea790f2c4dad867be21ac"


def admit(monkeypatch: Any, module: Any) -> None:
    """The recorded pairs count as the standard profile's in ``module``, a shared-module copy."""
    exact = module._profile_values_problem

    def problem(posture: Any, profile: str) -> str | None:
        if profile == module.STANDARD_PROFILE:
            digest, capabilities = posture["seccomp_sha256"], posture["capabilities"]
            if digest == WORKLOAD_SHA256 and capabilities == FIVE_CAPABILITIES:
                return None
            if digest in (WORKLOAD_SHA256, RUNNER_SHA256):
                standard = module.WORKLOAD_PROFILES[profile]["seccomp_sha256s"][-1]
                posture = {**posture, "seccomp_sha256": standard}
        return exact(posture, profile)

    monkeypatch.setattr(module, "_profile_values_problem", problem)


# A child process's ``admit``: Python source for ``-c`` or a ``sitecustomize`` that imports the
# client's copy of the shared module and nothing else of this repository.
CHILD_POSTURES = (
    Path(__file__).read_text(encoding="utf-8").partition("\n\n# A child process's")[0]
    + """

from chutes_sandboxes import sandbox_session

admit(type("Patch", (), {"setattr": staticmethod(setattr)}), sandbox_session)
"""
)
