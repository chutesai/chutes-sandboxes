"""The test doubles stay hermetic: a fake sandbox's root never depends on the host's resolver."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.fakes import executor


@pytest.mark.parametrize("vanishing", ["resolv.conf", "hosts"])
def test_a_fake_root_survives_a_host_file_replaced_mid_read(
    tmp_path, monkeypatch, vanishing
) -> None:
    """WSL replaces /etc/resolv.conf at runtime. A fake create that found it present and then
    read it mid-swap failed with FileNotFoundError, which failed an unrelated client test
    (test_an_unusable_sandbox_view_is_a_delivered_unknown[transcript]). The fake sandbox has no
    network, so its resolv.conf is fixed and the host's is never read; a copied host file
    replaced since its check is left out instead of failing the create."""
    host = Path("/etc") / vanishing
    reads: list[Path] = []
    is_file, read_bytes = Path.is_file, Path.read_bytes

    def present(self: Path) -> bool:
        return True if self == host else is_file(self)

    def gone(self: Path) -> bytes:
        reads.append(self)
        if self == host:
            raise FileNotFoundError(2, "No such file or directory", str(self))
        return read_bytes(self)

    monkeypatch.setattr(Path, "is_file", present)
    monkeypatch.setattr(Path, "read_bytes", gone)
    root = tmp_path / "root"
    executor.prepare_root(root)
    monkeypatch.undo()
    assert (root / "etc" / "resolv.conf").read_bytes() == executor.RESOLV_CONF
    assert Path("/etc/resolv.conf") not in reads
    if vanishing == "hosts":
        assert not (root / "etc" / "hosts").exists()
    # Negative: a host file still in place is copied as before.
    if Path("/etc/passwd").is_file():
        assert (root / "etc" / "passwd").read_bytes() == Path("/etc/passwd").read_bytes()


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("query", "status", "forwarded"),
    [
        ("493", 200, "755"),
        ("420", 200, "644"),
        ("0", 200, "0"),
        ("4095", 200, "7777"),
        # An old client's "0755" is parsed as 755 and forwarded as 0o1363: the fake records
        # exactly what the sandbox API would forward.
        ("0755", 200, "1363"),
        ("4096", 400, None),
        ("-1", 400, None),
        ("rwx", 400, None),
    ],
)
async def test_the_fake_parses_file_mode_as_the_api_does(
    fake_client, fake_stack, query, status, forwarded
) -> None:
    """The sandbox API's contract in the fake: ``mode`` is a decimal integer 0-4095, refused
    otherwise with 400 invalid_request before any write; the forwarded text is octal."""
    from chutes_sandboxes.client import new_key

    view = await fake_client.create_sandbox(
        {"image": "python:3.12-slim", "workdir": "/app"}, idempotency_key=new_key()
    )
    await fake_client.wait_running(view["id"], budget_seconds=30)
    response = await fake_client._http.put(
        f"/v1/sandboxes/{view['id']}/files",
        params={"path": "/tmp/m", "mode": query},
        content=b"x",
        headers=fake_client._headers(None),
    )
    assert response.status_code == status
    if status == 200:
        assert fake_stack.file_modes[-1]["forwarded"] == forwarded
        target = fake_stack.sandboxes[view["id"]].root / "tmp/m"
        assert target.stat().st_mode & 0o7777 == int(forwarded, 8)
    else:
        assert response.json()["error_code"] == "invalid_request"
        assert not (fake_stack.sandboxes[view["id"]].root / "tmp/m").exists()
