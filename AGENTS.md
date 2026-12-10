# Working on NAOME Protocol

This repository contains the Rust archive library, the `nao` CLI, the protocol whitepaper and its interoperable examples. Write repository content in English.

The protocol is designed exclusively for AI agents and other software systems. Design and evaluate the Rust API, CLI and exchange formats for automated decisions. A caller should be able to distinguish success, partial results and failure, and determine its next action from structured data without interpreting human-readable prose.

## Documentation

- Keep `README.md` to the protocol’s purpose, installation, one working first-use example and pointers to the specification and CLI help. Keep version-specific results, benchmarks, release notes and operational procedures out of the README. Edit it when a change makes those instructions inaccurate or changes what a new user needs to do.
- Put command options and defaults in CLI help. Put the canonical record encoding, exchange rules and evidence semantics in the existing specification.
- Keep the whitepaper a standalone research paper about the protocol. Include the problem, model, assumptions, analytical properties, worked examples, related work, limitations and proposed independent evaluation where relevant. Keep benchmark tables, machine-specific measurements, local experiment reports, CI results, release history and troubleshooting out of the paper. Present worked examples and proposed studies as such.
- Regenerate the checked-in PDF with `python3 tools/ci/whitepaper.py --write` when the TeX changes.
- Keep `MISSION.md` at the repository root as the concise statement of whom the protocol serves and what it should enable. Use it when evaluating findings against the project mission. Keep repository working instructions in `AGENTS.md`. Both files belong in the repository.
- Do not add other standalone Markdown documentation, implementation notes, handoffs, test reports, benchmark results, logs, sample databases or other run artifacts to the repository or release packages. Put run results in chat, CI logs or an explicitly requested external research record.
- Keep test fixtures to the minimum bytes that an automated test actually needs. Generate disposable inputs during the test. Check in fixed inputs or expected bytes only when a test needs an exact reference vector or must reject a specific obsolete encoding. Keep test-only fixtures out of release downloads.
- For a release, keep one English YAML entry per user-visible change in `.changes/v<Cargo version>/`. Use `kind: change` or `kind: upgrade`, a `body` describing the observed behavior, and `custom.area` naming the affected interface. An upgrade entry also needs `custom.action` with the caller's next step. Put the short opening in `summary.txt`. Run `python3 tools/ci/release_notes.py` for the editorial text. Release PR CI adds download links and SHA-256 values after all packages pass. Review the complete `release-notes.md` and eight files in its `release-candidate` artifact.
- To publish after merge, run **Full Cargo CI** on `main`, keep model qualification enabled and select **Request approval to publish**. Review that run's candidate, then approve its `protocol-release` deployment. Publication uses the artifact from that run and verifies the public tag, notes and asset digests before starting Homebrew sync. Leave publication unchecked for a dry run and supply the full release commit on main, or use the release PR preview. Never approve a deployment on the user's behalf.

## Implementation and verification

- Before version 1.0.0, support only the current formats and archive schema. Remove migrations, backfills and backward-compatibility code paths in the same change whenever you encounter them. Test that superseded formats are rejected.
- Before 1.0.0, validate the SQLite schema directly on every archive open without assigning or incrementing an archive layout version. Verify through read-only and writable CLI commands that rejected archives remain byte-identical.
- Preserve canonical CBOR record identities, payload identities and access checks. Test replay against the recorded horizon with the current evaluator. Exercise rejection of unsupported formats and archive layouts when changing storage or exchange.
- Test through the public library or CLI path affected by the change. Cover interruption and retry for changes to admission or replication.
- Use the pinned Rust toolchain and locked dependencies. The workspace CI runs formatting, Clippy, feature and platform tests. For packaging changes, inspect the built Cargo package and the unpacked native download.
- Distinguish measured resource use from modeled capacity. State the inputs, platform and units for performance comparisons.
