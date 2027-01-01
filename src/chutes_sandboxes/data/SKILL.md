---
name: chutes-sandboxes
description: Run a command, a test or untrusted code in an attested, throwaway sandbox on vms.chutes.ai with the chutes-sandboxes command or its MCP server. Use when asked to run something in a sandbox or away from this computer, to try a package or a script safely, to copy files into or out of a sandbox, or to list and delete running sandboxes. For containers, VMs and GPUs that stay, use the vms skill.
---

# Sandboxes with `chutes-sandboxes`

A sandbox runs a container image in a confidential VM of its own (Intel TDX or AMD SEV-SNP). Nothing
runs in it before its attestation is verified. Every command is recorded and signed. It is charged to
the user's Chutes balance by the second until it is deleted.

## Before anything

1. `chutes-sandboxes --version`. If it is missing:
   `uv tool install git+https://github.com/chutesai/chutes-sandboxes`. If the shell does not find it
   then, run it as `"$(uv tool dir --bin)/chutes-sandboxes"`.
2. In Codex, ask to run these commands outside its shell sandbox. They need the network and write to
   `~/.chutes`.
3. `chutes-sandboxes ps --json`. Exit 3: there is no usable key. Ask the user to run
   `chutes-sandboxes login`, which a person approves in a browser. Never print a key or put one on a
   command line.

## One command

```sh
chutes-sandboxes run python:3.12-slim --json -- python -c 'print(6 * 7)'
chutes-sandboxes run python:3.12-slim --allow pypi.org --allow files.pythonhosted.org \
  --upload ./src:/work/src --download /work/report.xml --workdir /work --timeout 20m \
  --json -- sh -c 'pip install -q pytest && pytest src --junitxml=report.xml'
```

`run` deletes its sandbox, also when the command fails or is stopped. Prefer it. A start takes about 10
seconds with a machine ready and up to 3.5 minutes without one, so give your shell 10 minutes for it.
When your shell stops waiting, the command goes on: wait for it. Before you start it again, look at
`chutes-sandboxes ps --json` and delete what is left of it.

## Several commands

```sh
ID=$(chutes-sandboxes create python:3.12-slim --ttl 1h)
chutes-sandboxes cp ./src "$ID":/work/src
chutes-sandboxes exec "$ID" --workdir /work --json -- python src/main.py
chutes-sandboxes cp "$ID":/work/out ./out
chutes-sandboxes rm "$ID" --json
```

- `$ID` is empty in a new shell. If each of your commands gets its own, write the id itself.
- Delete what you make, also after a failure. `chutes-sandboxes ps --json` lists what runs and what it
  costs. Other programs of the user can be in it: delete only what you made, or ask. Half a minute
  after its delete, `chutes-sandboxes ps --all --json` has a sandbox's final `cost_usd`.
- `rm` checks the sandbox's record and attestation. Use its results only when `rm` exited 0.
- For a command that outlasts your shell, `exec "$ID" --detach -- COMMAND` prints a process id, and
  `chutes-sandboxes wait "$ID" PROCESS` gives its output and exit code.

## Rules

- The network is closed. Name each host with `--allow HOST` when you make the sandbox.
- The command stands after `--` and runs without a shell. For one, write `-- sh -c '...'`.
- The output comes when the command ends.
- Put no key or password into a command, because the record keeps it.
- A public Docker Hub or GHCR image is imported the first time you name it, which takes longer.
- With `--json`, standard output has one JSON document. When `chutes-sandboxes` itself fails, it is empty
  and the last line of standard error is `{"ok": false, "error": {...}}`. A wrong command line prints its
  usage instead and exits 2.
- `run`, `exec` and `wait` exit with the command's own code. 124: `--timeout` stopped it. 125:
  `chutes-sandboxes` failed, and `error.exit_code` says why:

  | Code | Meaning | Do |
  |---|---|---|
  | 2 | a wrong option, image, host or path | fix the command |
  | 3 | no usable key | ask the user to run `chutes-sandboxes login` |
  | 4 | not permitted | ask the user |
  | 5 | not found | |
  | 6 | the sandbox has ended | make another |
  | 7 | the balance is too low | ask the user to add credits |
  | 8 | `wait` ended, the command still runs | wait again |
  | 9 | no machine is free, or 16 sandboxes run | delete one of yours, or try later |
  | 10 | the check failed | stop, do not use its results, tell the user |
  | 11 | too many requests | wait, then try again |
  | 12 | the site or the network | try again. With `delete_failed`, first `rm` the `error.details.sandbox_id` |

## MCP

`claude mcp add --scope user chutes-sandboxes -- chutes-sandboxes mcp`, or
`codex mcp add chutes-sandboxes -- chutes-sandboxes mcp`. The tools are `sandbox_run`,
`sandbox_create`, `sandbox_exec`, `sandbox_copy`, `sandbox_list`, `sandbox_delete` and `sandbox_wait`.
An answer with `"pending": true` names a `call`: pass it to `sandbox_wait`, and do not start the same
work again. What the server made is deleted when your session ends.

## More

- Docs: https://vms.chutes.ai/sandboxes/docs.md
- To check the hardware evidence on this computer, after `rm`: `chutes-sandboxes evidence "$ID" FILE`,
  then `chutes-sandboxes verify FILE`. The second needs the `verify` extra:
  `uv tool install --python 3.12 'chutes-sandboxes[e2ee,verify] @ git+https://github.com/chutesai/chutes-sandboxes'`
