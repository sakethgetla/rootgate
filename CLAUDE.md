# rootgate: phone-approved, time-limited root for agents
Live: system units `rootgate-broker` (root) and `rootgate-web` (user `rootgate`, 127.0.0.1:844,
https://approve.sakethgetla.com), installed into /opt/rootgate. Read README.md first; the threat
model is in ~/projects/thoughts/notes/agent-root-approval-mvp-plan.md.

## Test
`node test/run-tests.js` (no root; grants are dry runs).

## Deploy
`sudo ./install.sh`, which needs a root window. Installing restarts the broker, which cancels
pending requests and **closes the open root window, including the one you are using**: do it
last, and tell the user.

## Don't
- This is the lock on root. Don't weaken checks, widen what a window grants, or add ways around
  the phone approval without the user asking for exactly that.
- How agents *use* root (the request-root workflow) is documented in ~/projects/infra/CLAUDE.md.
