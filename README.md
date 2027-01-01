# NAOME Protocol

Agents use `nao` or the Rust library to exchange research evidence in a `.nao` archive, check it against a known snapshot and reassess claims when inputs change.

## Install

Download the native archive and its SHA-256 file from the [latest release](https://github.com/naome-core/naome-protocol/releases/latest). Verify the checksum, unpack the archive and add its directory to `PATH`.

## Capture and verify one reading

Run in an empty directory with a POSIX shell and `jq`. In a real exchange, give the recipient the full snapshot ID through an independent trusted channel.

```sh
set -eu
printf '12.5 mm\n' > reading.txt
lab_id() {
  nao --db lab.nao --full-ids "$@" | jq -er 'select(.status == "complete") | .data'
}
record=$(lab_id capture file reading.txt text/plain)
head=$(lab_id snapshot research)
nao --db lab.nao extract "$head" share.nao

nao --db share.nao open "$head"
nao --db share.nao recover file "$head" "$record" copy.txt --bytes 8
cmp reading.txt copy.txt
```

Check `status` before using `data`. Follow `next_action` on partial results or failures. Inspect `effect` before retrying a write.

## Discover the interface

- `nao describe` returns the JSON command tree. Use `nao describe recover file` for one operation or `nao recover file --help` for usage.
- `nao specification` returns the [specification index](spec/protocol.json). The [whitepaper](spec/research-evidence-protocol.pdf) explains the model and its limits.
