"""What the trial loop and the trial runners share for cancellation (SL-04 Cancel).

In the runner TD (``td_main``) one per-trial cancel path stops a trial's work for
the creator's cancel (the heartbeat's ``cancel_run_id``), the run-deadline cut and the
attempt deadline; ``child.run_trials`` and the runners import the one class from here, so
an ``except`` for it always matches whichever module runs as ``__main__``.
"""

from __future__ import annotations

# The cooperative stop cancels the in-flight command and model call, so the join need not
# outlast a 60 s per-command wait. Heartbeat lag (<= 15 s) + this join + the post stay
# inside the sandbox API's 60 s cancel grace (SL-04).
CANCEL_JOIN_SEC = 30.0


class TrialWorkNotStopped(RuntimeError):
    """Raised by a trial runner on cancel when its work did not stop in time.
    The runner then acknowledges nothing: no ``cancelled`` or cut result, no delete, the run
    credential dropped (``HOLDER.clear()``) and no ``run_finish``; the sandbox API's reconciliation
    (SL-04: after its 60 s grace it deletes every run sandbox and finalizes the open trials)
    settles the trial."""
