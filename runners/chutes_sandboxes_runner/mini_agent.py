"""The hosted ``mini-swe-agent``.

mini-swe-agent 2.4.6's own agent loop (``minisweagent.agents.default.DefaultAgent``), model class
(``minisweagent.models.litellm_model.LitellmModel``) and SWE-bench configuration
(``minisweagent/config/benchmarks/swebench.yaml`` of the installed wheel, sha256 pinned below),
run in the runner TD as Harbor's Terminus-2 and the function-calling agent are. Only the two
things the benchmark runner (``minisweagent.run.benchmarks.swebench``) gets from Docker are
replaced:

- **Where a command runs.** ``SandboxEnvironment`` stands in for ``DockerEnvironment``: each action
  is one recorded exec in the trial's agent sandbox, as root, in the config's ``cwd`` (/testbed),
  with the config's ``env`` (PAGER, MANPAGER, LESS, PIP_PROGRESS_BAR, TQDM_DISABLE) and
  ``BASH_ENV=/root/.bashrc`` for the command's own ``bash -c`` (the config's interpreter), stdout
  and stderr together, bounded by the config's ``timeout`` (60 s) inside the sandbox. A command
  that runs past it returns code -1 with its output so far and the exception text, as
  ``DockerEnvironment.execute`` does after ``subprocess.TimeoutExpired``; the agent goes on. The
  submission test is ``DockerEnvironment._check_finished``'s own code. The agent sandbox has no
  network (the run's allowlist is empty: patch transfer's agent plan is then the ``none`` plan).
- **Where the model is.** ``model_kwargs.api_base`` is the trial's gate route (loopback in the
  runner TD; the gate forwards the body with the run's model and ``max_tokens`` set to the run's
  output cap, end to end encrypted for a Chutes TEE model). ``model_name`` is
  ``openai/<model>``, the key the gate's placeholder. Nothing else is added to the request: no
  temperature, top_p, top_k or reasoning field, so the model's own generation defaults apply.
  ``cost_tracking`` is ``ignore_errors`` (the model has no LiteLLM price).

The task is the SWE-bench row's ``problem_statement`` byte for byte (from tests/config.json in the
runner's copy of the task, read before any create), as the benchmark runner passes
``instance["problem_statement"]``.

**Context window.** In a card-mode run the window is the run's ``run_limits.max_input_tokens``
(the model-limit row's cap, at most the served model's own), which may be smaller than the served
model holds. The model class then answers as a vLLM 0.35 server with that window would: a prompt
that alone reaches the window is refused (``ContextWindowExceededError``, one of LitellmModel's
abort exceptions; the completion is discarded and the agent ends without a submission); otherwise
the server clamps ``max_tokens`` to window − prompt, so a completion that went past the window is
discarded and the same request is sent once more with ``max_tokens`` = window − prompt (a fresh
sample from the clamped request, as that server would give). A completion within the window is
kept as it is. Other runs have no window check of the adapter's (``context_tokens`` None).

**End of the agent phase.** ``Submitted`` with a non-empty submission: the submission's bytes are
put in the agent sandbox and one recorded exec prints them (``SUBMISSION_PATH``), so the patch the
grader receives is the stdout of one exec of the agent sandbox, by digest, as patch transfer
requires; ``environment.submission_record`` names that exec. Any other end (``LimitsExceeded`` at
250 steps, ``RepeatedFormatError``, the emulated context error, Harbor's agent timeout) gives an
empty submission, which the grader does not run (SWE-bench 4.1.0 skips empty predictions). A
model call the gate does not complete (its latch, after the gate's own resends and LiteLLM's
retries) ends the trial as a provider fault (``ModelCallFailed``), never as an empty submission.

Records: mini-swe-agent's own trajectory (``mini-swe-agent.trajectory.json``), Harbor's ATIF copy
(``trajectory.json``, Harbor's converter) and ``mini-swe-agent.json`` (exit status, steps, peak
prompt tokens, submission digest) in the agent log directory.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import hashlib
import json
import os
import shlex
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

AGENT = "mini-swe-agent"
VERSION = "2.4.6"
IMPORT_PATH = "chutes_sandboxes_runner.mini_agent:MiniSweAgent"
# minisweagent/config/benchmarks/swebench.yaml of mini_swe_agent-2.4.6-py3-none-any.whl
# (the wheel envs/harbor's lock pins).
SWEBENCH_CONFIG_SHA256 = "9a9c86ac10428b86b932c972b15fefc2f7b6e92230bac5ebdc47e83232a8315e"
SUBMISSION_PATH = "/tmp/chutes/submission.diff"  # noqa: S108 - a path inside the agent sandbox
EXEC_SLACK_SEC = 30  # the API exec bound above the in-sandbox timeout
LOG_NAME = "mini-swe-agent.json"
TRAJECTORY_NAME = "mini-swe-agent.trajectory.json"
# Set before minisweagent is imported: no interactive setup, no startup banner, a config dir of
# its own, unknown model prices ignored.
MSWEA_ENV = {
    "MSWEA_CONFIGURED": "true",
    "MSWEA_SILENT_STARTUP": "1",
    "MSWEA_COST_TRACKING": "ignore_errors",
}


class ModelCallFailed(RuntimeError):
    """The gate did not complete a model call: a provider or platform fault, not scored."""


class AgentStopped(RuntimeError):
    """Harbor ended the agent phase (its agent timeout or the trial's cancel)."""


def _mswea_env() -> None:
    for key, value in MSWEA_ENV.items():
        os.environ.setdefault(key, value)
    os.environ.setdefault("MSWEA_GLOBAL_CONFIG_DIR", tempfile.mkdtemp(prefix="mswea-"))


def load_swebench_config(expected_sha256: str = SWEBENCH_CONFIG_SHA256) -> tuple[dict, str]:
    """The installed wheel's swebench.yaml (bytes checked against the pin) and its sha256."""
    _mswea_env()
    import yaml
    from minisweagent.config import builtin_config_dir

    raw = (Path(builtin_config_dir) / "benchmarks" / "swebench.yaml").read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != expected_sha256:
        raise RuntimeError("mini-swe-agent's swebench.yaml is not the pinned 2.4.6 file")
    return yaml.safe_load(raw), digest


def problem_statement(task_dir: Path) -> str:
    """The SWE-bench row's problem_statement (tests/config.json of the runner's task copy)."""
    row = json.loads((task_dir / "tests" / "config.json").read_text(encoding="utf-8"))
    text = row.get("problem_statement")
    if not isinstance(text, str) or not text:
        raise ValueError("tests/config.json has no problem_statement")
    return text


def timeout_text(argv: list[str], timeout: int) -> str:
    """Python's ``TimeoutExpired`` text for the docker argv ``DockerEnvironment.execute`` would
    have run (the container is named ``sandbox``)."""
    return f"Command '{argv!r}' timed out after {timeout} seconds"


class SandboxEnvironment:
    """mini-swe-agent's ``Environment`` over the trial's agent sandbox (module docstring)."""

    def __init__(
        self, harbor_env: Any, loop: asyncio.AbstractEventLoop, config: dict, stop: threading.Event
    ) -> None:
        self.harbor_env = harbor_env
        self.loop = loop
        self.config = dict(config)
        self.config.setdefault("cwd", "/")
        self.config.setdefault("timeout", 30)
        self.config.setdefault("env", {})
        self.config.setdefault("interpreter", ["bash", "-lc"])
        self.stop = stop
        self.calls: list[dict[str, Any]] = []

    def get_template_vars(self, **kwargs: Any) -> dict[str, Any]:
        import platform

        from minisweagent.utils.serialize import recursive_merge

        return recursive_merge(dict(self.config), platform.uname()._asdict(), kwargs)

    def serialize(self) -> dict:
        return {
            "info": {
                "config": {
                    "environment": dict(self.config),
                    "environment_type": f"{__name__}.SandboxEnvironment",
                }
            }
        }

    def _docker_argv(self, command: str, cwd: str) -> list[str]:
        argv = ["docker", "exec", "-w", cwd]
        for key, value in self.config["env"].items():
            argv += ["-e", f"{key}={value}"]
        return argv + ["sandbox", *self.config["interpreter"], command]

    def _wrapped(self, command: str, timeout: int) -> str:
        """The exec's ``bash -c`` text: stderr into stdout, then the config's interpreter on the
        command under ``timeout`` (KILL 5 s after TERM). BASH_ENV is set for that interpreter
        only, so the image's ~/.bashrc (conda activate testbed) runs once, for the command."""
        inner = " ".join(shlex.quote(part) for part in self.config["interpreter"])
        bash_env = self.config["env"].get("BASH_ENV")
        prefix = f"BASH_ENV={shlex.quote(bash_env)} " if bash_env else ""
        return f"exec 2>&1; {prefix}exec timeout -k 5 {int(timeout)} {inner} {shlex.quote(command)}"

    async def _exec(self, command: str, cwd: str, timeout: int) -> tuple[str, int, float]:
        env = {k: v for k, v in self.config["env"].items() if k != "BASH_ENV"}
        began = time.monotonic()
        result = await self.harbor_env.exec(
            self._wrapped(command, timeout),
            cwd=cwd,
            env=env,
            timeout_sec=int(timeout) + EXEC_SLACK_SEC,
        )
        return result.stdout or "", int(result.return_code), time.monotonic() - began

    def execute(self, action: dict, cwd: str = "", *, timeout: int | None = None) -> dict:
        if self.stop.is_set():
            raise AgentStopped("the agent phase ended")
        from minisweagent.environments.docker import DockerEnvironment

        command = action.get("command", "")
        cwd = cwd or self.config["cwd"]
        limit = int(timeout or self.config["timeout"])
        future = asyncio.run_coroutine_threadsafe(self._exec(command, cwd, limit), self.loop)
        stdout, code, elapsed = future.result()
        timed_out = code in (124, 137) and elapsed >= limit
        if timed_out:
            text = timeout_text(self._docker_argv(command, cwd), limit)
            output = {
                "output": stdout,
                "returncode": -1,
                "exception_info": f"An error occurred while executing the command: {text}",
                "extra": {"exception_type": "TimeoutExpired", "exception": text},
            }
        else:
            output = {"output": stdout, "returncode": code, "exception_info": ""}
        last = getattr(self.harbor_env, "last_exec", None) or {}
        self.calls.append(
            {
                "seq": last.get("outcome_seq"),
                "returncode": output["returncode"],
                "timed_out": timed_out,
                "ms": int(elapsed * 1000),
            }
        )
        DockerEnvironment._check_finished(self, output)  # raises Submitted, as upstream
        return output


def make_model(
    config: dict,
    api_base: str,
    model: str,
    max_tokens: int,
    context_tokens: int | None,
    stats: dict,
    stop: threading.Event | None = None,
    call_timeout: float = 600.0,
):
    """LitellmModel with the config's model section, aimed at the gate, and the card window."""
    import litellm
    from minisweagent.models.litellm_model import LitellmModel

    class GateModel(LitellmModel):
        # A gate refusal is not retried by mini-swe-agent's own retry loop (the gate resent).
        abort_exceptions = [*LitellmModel.abort_exceptions, ModelCallFailed, AgentStopped]

        def _call(self, messages, **kwargs):
            if stop is not None and stop.is_set():
                raise AgentStopped("the agent phase ended")
            try:
                return super()._query(messages, **kwargs)
            except (
                litellm.exceptions.AuthenticationError,
                litellm.exceptions.PermissionDeniedError,
            ) as exc:
                # The gate answers 401/403 once the trial is latched: a provider/platform fault.
                raise ModelCallFailed(f"the gate refused the call ({type(exc).__name__})") from None

        def _query(self, messages, **kwargs):
            response = self._call(messages, **kwargs)
            usage = getattr(response, "usage", None)
            prompt = int(getattr(usage, "prompt_tokens", 0) or 0)
            completion = int(getattr(usage, "completion_tokens", 0) or 0)
            stats["peak_prompt_tokens"] = max(stats.get("peak_prompt_tokens", 0), prompt)
            if context_tokens is None:
                return response
            if prompt >= context_tokens:
                stats["context_exceeded"] = {"prompt_tokens": prompt}
                raise litellm.exceptions.ContextWindowExceededError(
                    message=(
                        f"This model's maximum context length is {context_tokens} tokens. "
                        f"However, your request has {prompt} input tokens."
                    ),
                    model=self.config.model_name,
                    llm_provider="openai",
                )
            if prompt + completion > context_tokens:
                clamped = context_tokens - prompt
                stats["clamped_resends"] = stats.get("clamped_resends", 0) + 1
                return self._call(messages, **{**kwargs, "max_tokens": clamped})
            return response

    model_cfg = dict(config.get("model") or {})
    model_cfg["model_name"] = f"openai/{model}"
    kwargs = dict(model_cfg.get("model_kwargs") or {})
    # The HTTP wait on the gate route stays above the gate's own call deadline.
    kwargs.update({"api_base": api_base, "api_key": "gate", "timeout": call_timeout})
    model_cfg["model_kwargs"] = kwargs
    model_cfg["cost_tracking"] = "ignore_errors"
    return GateModel(**model_cfg)


def _harbor_base():
    from harbor.agents.base import BaseAgent

    return BaseAgent


class MiniSweAgent(_harbor_base()):  # type: ignore[misc]
    """The hosted mini-swe-agent (module docstring)."""

    def __init__(
        self,
        logs_dir: Path,
        model_name: str | None = None,
        *,
        api_base: str,
        model: str,
        problem_statement: str,
        max_output_tokens: int,
        context_tokens: int | None = None,
        call_timeout: float = 600.0,
        config_sha256: str = SWEBENCH_CONFIG_SHA256,
        **kwargs: Any,
    ) -> None:
        super().__init__(logs_dir, model_name, **kwargs)
        self.api_base = api_base.rstrip("/")
        self.model = model
        self.problem_statement = problem_statement
        self.max_output_tokens = int(max_output_tokens)
        self.context_tokens = None if context_tokens is None else int(context_tokens)
        self.call_timeout = float(call_timeout)
        self.config, self.config_sha256 = load_swebench_config(config_sha256)
        self.log: dict[str, Any] = {}

    @staticmethod
    def name() -> str:
        return AGENT

    def version(self) -> str | None:
        return VERSION

    async def setup(self, environment: Any) -> None:
        """Nothing to install: the agent runs in the runner TD."""

    async def _put_submission(self, environment: Any, submission: str) -> dict:
        """The submission's bytes as the stdout of one recorded exec of the agent sandbox."""
        data = submission.encode("utf-8", "surrogatepass")
        with tempfile.NamedTemporaryFile(delete=False) as handle:
            handle.write(data)
            local = handle.name
        try:
            await environment.exec("mkdir -p /tmp/chutes", timeout_sec=60)
            await environment.upload_file(local, SUBMISSION_PATH)
        finally:
            os.unlink(local)
        await environment.exec(f"cat {SUBMISSION_PATH}", timeout_sec=60)
        last = getattr(environment, "last_exec", None) or {}
        digest = hashlib.sha256(data).hexdigest()
        if last.get("stdout_sha256") != digest or last.get("stdout_bytes_total") != len(data):
            raise RuntimeError("the submission exec did not print the submission whole")
        return {"exec_seq": last.get("outcome_seq"), "sha256": digest, "bytes": len(data)}

    async def run(self, instruction: str, environment: Any, context: Any) -> None:
        from minisweagent.agents.default import DefaultAgent

        loop = asyncio.get_running_loop()
        stop = threading.Event()
        stats: dict[str, Any] = {}
        env = SandboxEnvironment(environment, loop, self.config.get("environment") or {}, stop)
        model = make_model(
            self.config,
            self.api_base,
            self.model,
            self.max_output_tokens,
            self.context_tokens,
            stats,
            stop,
            self.call_timeout,
        )
        agent_cfg = dict(self.config.get("agent") or {})
        agent_cfg["output_path"] = self.logs_dir / TRAJECTORY_NAME
        # The benchmark's limit is its step limit; the config's dollar limit would depend on
        # whether LiteLLM can price the model. The trial's model budget bounds spend.
        agent_cfg["cost_limit"] = 0
        agent = DefaultAgent(model, env, **agent_cfg)
        self.log = {
            "agent": AGENT,
            "version": VERSION,
            "config_sha256": self.config_sha256,
            "step_limit": agent.config.step_limit,
            "context_tokens": self.context_tokens,
            "exit_status": None,
            "submission": None,
        }
        environment.submission_record = None
        executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=1, thread_name_prefix="mini-swe-agent"
        )
        exit_status, submission, fault = None, "", None
        try:
            # A thread of the trial's own for the whole agent phase: the loop's default executor
            # is shared and small (min(32, cpus + 4)), so trials past its size would wait in its
            # queue while their agent timeout runs.
            info = await loop.run_in_executor(executor, agent.run, self.problem_statement)
            exit_status = info.get("exit_status")
            submission = (info.get("submission") or "") if exit_status == "Submitted" else ""
        except asyncio.CancelledError:
            stop.set()
            exit_status = "AgentStopped"
            raise
        except ModelCallFailed as exc:
            exit_status, fault = "ModelCallFailed", exc
        except Exception as exc:  # noqa: BLE001 - upstream's own exits raise after recording
            exit_status = type(exc).__name__
        finally:
            stop.set()
            executor.shutdown(wait=False)
            environment.agent_exit_status = exit_status
            self.log.update(
                exit_status=exit_status,
                steps=agent.n_calls,
                peak_prompt_tokens=stats.get("peak_prompt_tokens"),
                context_exceeded=stats.get("context_exceeded"),
                clamped_resends=stats.get("clamped_resends", 0),
                commands=len(env.calls),
                command_timeouts=sum(c["timed_out"] for c in env.calls),
            )
            if exit_status in ("AgentStopped",):
                environment.submission_record = {"empty": True}
            self._write(context)
        if fault is not None:
            raise fault
        record = await self._put_submission(environment, submission)
        environment.submission_record = record
        self.log["submission"] = record
        self._write(context)

    def _write(self, context: Any) -> None:
        self.logs_dir.mkdir(parents=True, exist_ok=True)
        (self.logs_dir / LOG_NAME).write_text(json.dumps(self.log, indent=1, sort_keys=True))
        traj = self.logs_dir / TRAJECTORY_NAME
        if traj.is_file():
            try:
                from harbor.agents.installed.mini_swe_agent import convert_and_save_trajectory

                convert_and_save_trajectory(
                    traj,
                    self.logs_dir / "trajectory.json",
                    str(getattr(self, "session_id", None) or "trial"),
                )
            except Exception as exc:  # noqa: BLE001 - the ATIF copy is a convenience
                self.logger.debug("no ATIF copy of the trajectory: %s", type(exc).__name__)
        if context is not None:
            context.metadata = {
                k: self.log.get(k)
                for k in ("exit_status", "steps", "peak_prompt_tokens", "config_sha256")
            }


def agent_kwargs(
    api_base: str | None,
    model: str,
    max_output_tokens: int,
    *,
    context_tokens: int | None,
    call_deadline: float | None,
) -> dict[str, Any]:
    """The Harbor ``AgentConfig.kwargs`` of a trial (``harbor_run`` adds the task's
    ``problem_statement`` before any create): the trial's gate route, the run's model and output
    cap, a card-mode run's window (None otherwise) and an HTTP wait 60 s above the gate's call
    deadline."""
    if not api_base:
        raise ValueError("mini-swe-agent needs the trial's gate")
    from chutes_sandboxes_runner.gate import CALL_DEADLINE

    deadline = float(call_deadline) if call_deadline is not None else CALL_DEADLINE
    return {
        "api_base": api_base,
        "model": model,
        "max_output_tokens": int(max_output_tokens),
        "context_tokens": context_tokens,
        "call_timeout": deadline + 60.0,
    }
