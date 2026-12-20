"""Node's TLS client against the model relay's TLS, as an installed-CLI root-mode agent meets it:
the relay root (a name-constrained P-256 CA, ``tests.fakes.relay_root``, the form the shared
module's ``check_relay_root`` holds) and its relay leaf, served by the relay with the runner's own
server context (``variant.relay_ssl_context``) on loopback. Node trusts the root only through
``NODE_EXTRA_CA_CERTS``, the variable the root-mode driver sets to the CA file it uploads: it then
accepts the relay for the relay name, and refuses another name, a leaf the root signed for a name
outside its constraint, and the relay without the CA file. Skipped when ``node`` is not on the
host. No socket leaves loopback; every key is generated here."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import ssl
from pathlib import Path

import pytest
from chutes_sandboxes_runner import relay as rl
from chutes_sandboxes_runner import sandbox_session as ss
from chutes_sandboxes_runner import variant

from tests.fakes import relay_root as rr

pytestmark = [
    pytest.mark.anyio,
    pytest.mark.skipif(shutil.which("node") is None, reason="node is not on this host"),
]

# One HEAD /api/hello (the relay's local probe, no token) over TLS to 127.0.0.1 with ``servername``
# the name to verify; prints {"status": <code>} or {"error": <code>, "reason": <message>}.
PROBE = """
const https = require("https");
const [port, name] = process.argv.slice(1);
const request = https.request(
  {host: "127.0.0.1", port: Number(port), servername: name, method: "HEAD", path: "/api/hello",
   timeout: 10000},
  (response) => { console.log(JSON.stringify({status: response.statusCode})); response.resume(); },
);
request.on("error", (error) => console.log(JSON.stringify({error: error.code, reason: error.message})));
request.on("timeout", () => request.destroy(new Error("timeout")));
request.end();
"""


async def _node(tmp_path: Path, port: int, name: str, ca_file: Path | None) -> dict:
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(tmp_path)}
    if ca_file is not None:
        env["NODE_EXTRA_CA_CERTS"] = str(ca_file)
    process = await asyncio.create_subprocess_exec(
        shutil.which("node") or "node",
        "-e",
        PROBE,
        str(port),
        name,
        env=env,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    out, _err = await asyncio.wait_for(process.communicate(), timeout=60)
    return json.loads(out.decode().strip().splitlines()[-1])


async def _serving(context: ssl.SSLContext):
    server = await rl.start(rl.Relay(model="m/x"), "127.0.0.1", 0, ssl_context=context)
    return server, server.sockets[0].getsockname()[1]


async def test_node_trusts_the_relay_root_from_node_extra_ca_certs_for_the_relay_name_only(
    tmp_path,
) -> None:
    root = rr.RelayRoot()
    material = root.material()
    context = variant.relay_ssl_context(material, root.session())
    ca_file = tmp_path / "relay-root.pem"
    ca_file.write_text(root.pem)
    server, port = await _serving(context)
    try:
        # The relay name: accepted, the relay's probe answered.
        assert await _node(tmp_path, port, ss.RELAY_ROOT_NAME, ca_file) == {"status": 200}
        # Another name for the same leaf: refused.
        refused = await _node(tmp_path, port, "relay.example.org", ca_file)
        assert refused["error"] == "ERR_TLS_CERT_ALTNAME_INVALID"
        # Without the CA file node trusts no issuer of the relay's leaf: the root the relay
        # sends after its leaf is a self-signed certificate node does not know.
        untrusted = await _node(tmp_path, port, ss.RELAY_ROOT_NAME, None)
        assert untrusted["error"] == "SELF_SIGNED_CERT_IN_CHAIN"
    finally:
        server.close()
        await server.wait_closed()


async def test_node_refuses_a_leaf_the_root_signed_outside_its_name_constraint(tmp_path) -> None:
    """The root's name constraint holds in node's own verification: a leaf it signed for another
    name is refused for that name even with the root trusted (the runner's own context never
    serves such a leaf: ``check_relay_leaf`` refuses it)."""
    root = rr.RelayRoot()
    key, leaf = root.leaf(names=("relay.example.org",))
    with pytest.raises(variant.RelayUnavailable):
        variant.relay_ssl_context(
            {"chain_pem": rr.pem(leaf) + root.pem, "key_pem": rr.key_pem(key)}, root.session()
        )
    chain = tmp_path / "chain.pem"
    chain.write_text(rr.pem(leaf) + root.pem + rr.key_pem(key))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(chain))
    chain.unlink()
    ca_file = tmp_path / "relay-root.pem"
    ca_file.write_text(root.pem)
    server, port = await _serving(context)
    try:
        refused = await _node(tmp_path, port, "relay.example.org", ca_file)
        # OpenSSL's verification fails on the root's name constraint (node names the code
        # UNSPECIFIED and gives OpenSSL's reason).
        assert refused == {"error": "UNSPECIFIED", "reason": "permitted subtree violation"}
    finally:
        server.close()
        await server.wait_closed()
