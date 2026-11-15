# rootgate: phone-approved, time-limited root for agents
Live: system units `rootgate-broker` (root) and `rootgate-web` (user `rootgate`, 127.0.0.1:844,
https://approve.sakethgetla.com), installed into /opt/rootgate. Read README.md first; the threat
model is in ~/projects/thoughts/notes/agent-root-approval-mvp-plan.md.

## Workspace rules
Before working, read `~/projects/AGENTS.md` if present, including from worktrees.
If this repository is cloned elsewhere without that workspace file, follow this file on its own.

## Test
`node test/run-tests.js` (no root; grants are dry runs).

## Deploy
Commit, open a root window, then `release deploy rootgate`: it builds from the commit, runs the tests,
runs `sudo ./install.sh` from the release, and checks the approval page. Installing restarts the
broker, which cancels pending requests and **closes the open root window, including the one you are
using**: do it last, and tell the user. `release rollback rootgate` reinstalls the previous release.

## Don't
- This is the lock on root. Don't weaken checks, widen what a window grants, or add ways around
  the phone approval without the user asking for exactly that.
- How agents *use* root (the request-root workflow) is documented in ~/projects/infra/AGENTS.md.
