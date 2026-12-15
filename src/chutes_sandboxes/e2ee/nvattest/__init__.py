"""chutes-api nv-attest's GPU appraisal, copied for the in-TD GPU check.

The runner VM asks NVIDIA's Remote Attestation Service for its verdict on an instance's GPUs and
checks the answer itself (``chutes_sandboxes.e2ee.nras``) with the same code chutes-api's
``chutes-nvattest`` appraises with, as of chutes-api ``f49d4de4``:

- ``jwks``: ``verify_token``, NRAS's tokens verified with PyJWT and ``cryptography`` only (no
  NVIDIA SDK) through each key's ``x5c`` up to a pinned anchor, at a given time. Its
  ``fetch_jwks`` is not used here: the caller fetches the key set and records it;
- ``policy`` and ``policy/gpu_claims_v3.json``: the appraisal policy (version 3, the claims
  version 3.0, NRAS's intermediates 004 and 005 as the pinned anchors, the ``ppcie-per-gpu``
  mode of 2026-11-08 and the audited ``nvle`` mode the Blackwell rule applies),
  ``appraise_eat`` and the multi-GPU mode rules;
- ``spdm`` and ``chain``: the device-signed report parser and the device identity of a GPU's
  certificate chain; ``topology`` (Protected-PCIe with switch evidence; not used by the
  ``ppcie-per-gpu`` or ``nvle`` check);
- ``environment``: ``MisconfiguredError`` only, the one name ``policy`` imports from it.

They are copies, never edited here: ``tools/sync_shared.py`` compares them with a chutes-api
checkout (``--check --chutes-api``) and takes them in (``--sync``). A copy is the owner's bytes
with the package name ``chutes_nvattest`` replaced by this package's; ``tests/unit/
test_e2ee_nvattest_copies.py`` pins each owner file's sha256 (``f49d4de4``'s code; later owner
revisions changed docstrings and comments only).

``jwks`` imports PyJWT, so nothing in ``chutes_sandboxes`` imports this package at module load:
``nras`` imports it when it appraises (the ``e2ee`` extra carries PyJWT).
"""
