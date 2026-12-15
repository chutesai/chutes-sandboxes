"""``python -m chutes_sandboxes.e2ee serve``: the local E2EE gateway's command line
(``chutes_sandboxes.e2ee_serve``; the gateway is ``chutes_sandboxes.e2ee_gateway``). This package
opens no connection, logs nothing and prints nothing (``tests/unit/test_e2ee_crypto.py``): this
entry point only hands over to the command line outside it."""

from chutes_sandboxes.e2ee_serve import main

if __name__ == "__main__":
    raise SystemExit(main())
