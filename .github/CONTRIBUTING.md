# Contributing to NAOME Protocol

Issues and pull requests are welcome. You can open a pull request directly for a focused fix. For a change to the protocol, archive format or public interfaces, an issue is a useful place to discuss the behavior and interoperability impact before investing in an implementation.

## Reporting an issue

Choose a bug report or proposal in [Issues](https://github.com/naome-core/naome-protocol/issues/new/choose). For a bug, include the version or commit, platform, expected behavior, observed result and a small example with synthetic data. Questions can use a blank issue. Keep credentials, private archives and identifying research data out of public reports.

Report suspected vulnerabilities through [private vulnerability reporting](https://github.com/naome-core/naome-protocol/security/advisories/new). An issue, comment or label never authorizes a merge, release or workflow run.

## Sending a change

1. Fork the repository, branch from current `main` and keep the change focused. Use English for repository content.
2. Follow [the repository instructions](../AGENTS.md). Test the changed public Rust or CLI behavior with the pinned Rust toolchain and locked dependencies. Document compatibility effects when changing an archive or exchange format.
3. Open a pull request to `main` with a short summary of the change and its purpose. Mention relevant issues and share test evidence in the PR discussion. Mark the PR ready when you want a maintainer review.
4. The maintainer inspects proposed workflows and build inputs before allowing fork CI to run. This permission starts tests. Address review feedback and keep the branch up to date.

Only **@EliasPapavlassopoulos** merges pull requests into `main`. The current change must pass all required checks against the latest base, and outstanding conversations must be resolved. The maintainer's merge records the decision for both their own PRs and external contributions. A separate GitHub approval is optional. Contributors do not need release credentials, a protected tag or deployment approval.
