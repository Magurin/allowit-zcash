# Repository rules

- This repository is private and belongs to the owner's personal account. It is separate from the `allowit-hq`
  organization: add no remote, submodule or pull request there, log no task there and change no repository there.
- The work follows [the plan](docs/plan/README.md). Spikes come before design. A spike leaves a report under
  `docs/spikes/` with commands, transaction ids and versions.
- Commits carry the owner's identity only: no co-author trailer and no mention of an assistant.
- Test keys only. No mainnet key, seed or funds. Never commit a key or a keystore.
- A Zcash fact that a design depends on is re-read from its primary source or shown on regtest first. The stack
  changes often: pin versions and name them.
- The node runs in Docker. This machine has 16 GB: one node container, no second heavy build beside it.
