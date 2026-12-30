# NAOME Research Evidence Protocol

NAOME Protocol records the evidence and assumptions behind scientific claims. A recipient can assess a claim against a specific archive snapshot and revisit that assessment when a premise changes. The Rust library and its command-line tool, `nao`, use the same portable `.nao` file for local work, sharing and independent checks.

## Install

Download the archive and matching SHA-256 file for your platform from [Releases](https://github.com/naome-core/naome-protocol/releases). Verify the checksum, extract the archive and add its directory to your PATH. To install from a source checkout, run `cargo install --locked --path .` with Rust and a C toolchain available.

## Work in a local archive

In an empty directory, create a file named `reading.txt` containing the word `reading`. Capture it in `evidence.nao` and take a snapshot.

```sh
nao capture file reading.txt text/plain
nao snapshot research --full-ids
```

Use the full snapshot ID in the second command’s `data` field in place of `SNAPSHOT_ID`. Local results usually use short names. Use `--full-ids` for evidence or `nao refs` to expand names in the same archive. Extract a fresh file for a second lab. The recipient checks the independently obtained ID, merges the evidence into a local archive and looks up the original descriptor.

```sh
nao extract SNAPSHOT_ID study.nao
nao --db study.nao open SNAPSHOT_ID
nao --db lab.nao merge --source study.nao SNAPSHOT_ID
echo '{"filter":{"kind":"descriptor"}}' | nao --db lab.nao search - --head SNAPSHOT_ID
```

Select a working file with `--db` or set `NAO_ARCHIVE` to an absolute path. Use `nao describe` for the JSON command tree, `nao describe extract` for one operation or `nao COMMAND --help` for usage and options. Read `status`, `next_action`, `effect` and `data` in each JSON result.

The [specification index](spec/protocol.json) identifies the modules, reference vectors and [CBOR bootstrap kit](spec/kits/A.json). Run `nao specification --resolve` for the full edition or `nao specification --module archive --resolve` for the archive and its prerequisites. Use `nao describe --capabilities` for the index ID and supported operations and `nao specification --raw` for the exact index bytes. The [whitepaper](spec/research-evidence-protocol.pdf) explains the model, assumptions and worked examples.
