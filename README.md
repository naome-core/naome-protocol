# NAOME Research Evidence Protocol

NAOME Protocol records the evidence and assumptions behind scientific claims. A recipient can assess a claim against a specific archive snapshot and revisit that assessment when a premise changes. The Rust library and its command-line tool, `nao`, store and exchange content-addressed records.

## Install

Download the archive and matching SHA-256 file for your platform from [Releases](https://github.com/naome-core/naome-protocol/releases). Verify the checksum, extract the archive and add its directory to your PATH. To install from a source checkout, run `cargo install --locked --path .` with Rust and a C toolchain available.

## Work in a local archive

In an empty directory, create a text file named `reading.txt` containing the word `reading`. Capture it in a local archive and take a snapshot.

```sh
nao capture reading.txt text/plain
nao snapshot research
```

Copy the snapshot ID from the second command and use it in `nao discover SNAPSHOT_ID --kind descriptor`. The result includes the descriptor ID returned by `capture`.

Set `NAO_ARCHIVE` to an absolute path to use the same archive from other directories. `nao status` shows the active archive and evidence awaiting a snapshot. After capturing more evidence, run `nao snapshot research --continue` to advance the full snapshot. Run `nao --help` to list commands or `nao COMMAND --help` for a command’s options.

The [specification index](spec/protocol.json) identifies the protocol modules, [CBOR bootstrap kit](spec/kits/A.json) and [exchange example](spec/examples/exchange.json). Run `nao specification --resolve` for the full edition or `nao specification --module exchange --resolve` for exchange and its prerequisites. Use `nao capabilities` for the index ID and supported operations. The [whitepaper](spec/research-evidence-protocol.pdf) explains the model, assumptions and worked examples.
