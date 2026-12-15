"""A scripted, model-like Harbor agent for the request-budget test.

No model: a fixed script of ``STEPS`` steps. Each step does what one Terminus-2 episode does to
the environment: send a command, then read its output and poll until it is done (here: one
exec that starts the command and writes its output to a file, then two reads of that file).
Each step begins with a ``chutes_sandboxes.stack`` log line (and the run ends with one), so the
client's per-attempt debug lines can be counted per step.
"""

from __future__ import annotations

import logging
from typing import Any

from harbor.agents.base import BaseAgent

LOG = logging.getLogger("chutes_sandboxes.stack")
STEPS = 50
STEP_MARK = "scripted agent step "


class ScriptedAgent(BaseAgent):
    @staticmethod
    def name() -> str:
        return "stack-scripted"

    def version(self) -> str | None:
        return "1"

    async def setup(self, environment: Any) -> None:
        return None

    async def run(self, instruction: str, environment: Any, context: Any) -> None:
        for step in range(STEPS):
            LOG.info("%s%d", STEP_MARK, step)
            out = f"/tmp/stack-step-{step}.out"
            await environment.exec(f"(ls -la /app; echo step {step}) > {out} 2>&1", timeout_sec=60)
            for _ in range(2):
                await environment.exec(f"cat {out}", timeout_sec=60)
        LOG.info("%sdone", STEP_MARK)
