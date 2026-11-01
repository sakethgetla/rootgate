# rootgate

The agent asks for a time-limited root window; I approve or deny it on my phone.
Design and threat model: `~/projects/thoughts/notes/agent-root-approval-mvp-plan.md`.

## Parts
- `bin/broker.js`: root service. Holds all state, verifies phone signatures, grants root
  by writing `/etc/sudoers.d/95-rootgate-agent` and removes it with both an in-process
  timer and a `systemd-run` timer. Removes leftovers on start and stop.
- `bin/server.js`: approval page on `127.0.0.1:844`, runs as user `rootgate`. Holds no
  secrets; forwards `pending`, `decide` and `enroll` to the broker.
- `public/`: the PWA. The phone creates a non-extractable ECDSA P-256 key with WebCrypto
  and signs every list and decision.
- `bin/request-root`: what the agent runs. `request-root --reason "why" [--minutes 30]`.
- `bin/rootgate`: admin CLI (root): `enroll`, `list`, `revoke`, `pending`, `approve`,
  `deny`, `end-window`, `status`.

## Develop
- Tests (no root, dry grant): `node test/run-tests.js`
- Preview: `~/bin/preview run -d rootgate/main -- ./scripts/dev.sh`, then
  `. scripts/dev-env.sh; bin/rootgate enroll` and `bin/request-root --reason test`.
  Dev mode writes a marker file in `~/.rootgate-dev`, never sudoers.

## Install / update
`sudo ./install.sh` (uninstall: `sudo ./install.sh --uninstall [--purge]`).
Restarting the broker cancels pending requests and closes an open root window.
