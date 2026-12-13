# NAOME Research Evidence Protocol

NAOME Protocol records the evidence and assumptions behind scientific claims. A recipient can assess a claim against a specific archive snapshot and revisit that assessment when a premise changes. The Rust library and its command-line tool, `nao`, store and exchange content-addressed records.

## Install

Download the archive and matching SHA-256 file for your platform from [Releases](https://github.com/naome-core/naome-protocol/releases). Verify the checksum, extract the archive and add its directory to your PATH. To install from a source checkout, run `cargo install --locked --path .` with Rust and a C toolchain available.

## Work in a local archive

In an empty directory, create a text file named `reading.txt` containing the word `reading`. Capture it in a local archive, take a snapshot and find the reading.

```sh
nao capture reading.txt text/plain
nao snapshot research
nao find reading
```

Set `NAO_ARCHIVE` to an absolute path to use the same archive from other directories. `nao status` shows the active archive and evidence awaiting a snapshot. After capturing more evidence, run `nao snapshot research --continue` to advance the full snapshot. Run `nao --help` to list commands or `nao COMMAND --help` for a command’s options.

The [whitepaper](spec/research-evidence-protocol.pdf) describes the scientific model, its assumptions and worked examples. The [scientific assessment profiles](spec/kits/scientific-assessment.txt) specify how to verify the example claims. A [complete exchange file](spec/examples/exchange.json) and the [CBOR bootstrap kit](spec/kits/A.json) provide machine-readable examples.
