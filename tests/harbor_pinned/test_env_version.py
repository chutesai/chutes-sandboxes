"""The Harbor environments' versions, and what the adapter relies on in Harbor's classes."""

import inspect
from importlib.metadata import PackageNotFoundError, version

import harbor
import pytest
from harbor.environments.base import BaseEnvironment
from harbor.models.job.plugin import BaseJobPlugin
from harbor.verifier.base import BaseVerifier

import chutes_sandboxes.harbor as ch
from chutes_sandboxes import plans

# Harbor's methods the adapter overrides. One that Harbor drops or renames would never be called.
OVERRIDES = {
    "_apply_network_policy",
    "_download_dir_with_exclusions_impl",
    "_validate_definition",
    "capabilities",
    "download_dir",
    "download_dir_filtered",
    "download_file",
    "exec",
    "is_dir",
    "is_file",
    "start",
    "stop",
    "type",
    "upload_dir",
    "upload_file",
}


def test_harbor_environment_versions() -> None:
    assert version("harbor") == harbor.__version__
    assert harbor.__version__ in ch.TESTED_HARBOR
    first, last = (tuple(map(int, tested.split(".")[:2])) for tested in ch.TESTED_HARBOR)
    assert plans.HARBOR_CALLS[0] <= first and plans.HARBOR_CALLS[1] == last
    with pytest.raises(PackageNotFoundError):
        version("verifiers")


def test_harbor_still_has_every_method_the_adapter_overrides() -> None:
    shared = vars(ch.ChutesEnvironment).keys() & vars(BaseEnvironment).keys()
    assert {name for name in shared if not name.startswith(("__", "_abc"))} == OVERRIDES


@pytest.mark.parametrize(
    ("ours", "base"),
    [
        (ch.ChutesEnvironment, BaseEnvironment),
        (ch.PatchTransferVerifier, BaseVerifier),
        (ch.ChutesEvidencePlugin, BaseJobPlugin),
        (ch.ChutesE2EEPlugin, BaseJobPlugin),
    ],
)
def test_every_override_takes_what_harbor_passes(ours, base) -> None:
    for name in vars(ours).keys() & vars(base).keys() - {"__init__"}:
        if not callable(getattr(base, name)):
            continue
        accepted = inspect.signature(getattr(ours, name)).parameters
        if any(p.kind is p.VAR_KEYWORD for p in accepted.values()):
            continue
        lacking = set(inspect.signature(getattr(base, name)).parameters) - set(accepted)
        assert not lacking, f"{name} lacks {sorted(lacking)}"
