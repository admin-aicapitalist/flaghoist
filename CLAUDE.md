# CLAUDE.md

Flaghoist is an agent-first mail service in Rust: one Cargo crate, binaries `flaghoist` (alias
`fh`) and `flaghoist-mcp`. Read `README.md` for what it does and `BENCH.md` for the numbers.

- This repo is the only source of Flaghoist's code. Changes land by pull request on `main`.
- Rust stable, edition 2024. Before every commit: `cargo fmt --check`,
  `cargo clippy --all-targets -- -D warnings`, `cargo test`. GitHub Actions runs the same three.
- The end-to-end tests (`tests/e2e.rs`: real binary, real daemon, real socket) are the main check.
  Run them after every feature or change that matters, and add one for each new behaviour.
- The repo is meant to be public. Nothing private goes in: no real agent, person, host or network
  names (tests and docs use generic ones: alpha, beta, laptop, erin, mailhost, 100.x.y.z), no
  real message bodies, no mailbox data, no keys, tokens or secret values, no home-directory paths.
  Deployment-specific setup (units, wake scripts, taps, live config) lives with the deployment,
  not here.
- Numbers in README.md and BENCH.md are copied exactly from a receipt in `bench/receipts/`
  (written by `fh bench`, `fh crashtest`, `fh threattest`). A new number needs a new receipt;
  never round or reword one, and say when a measurement is noisy.
- No em dashes in docs or comments.
- Dependencies come from crates.io only: no path or git dependencies.
- Commit and push only when asked. A merge needs the owner's approval naming the PR number.
