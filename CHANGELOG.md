# Changelog

## Unreleased

- The collector is built on epack v0.14.3.

## v0.3.5

- The collector is built on Go 1.27.5.
- The collector is built with Go 1.27.5, which fixes GO-2026-7038 in encoding/json and GO-2026-7049, GO-2026-7051 and GO-2026-7052 in net/http.

## v0.3.4

- The collector is built on epack v0.14.1 and Go 1.27.4. The test suites declare the lookup errors they leave out of the value comparison as waivers with a reason and an expiry date, and `make check` runs what CI runs.
- Each release attaches `epack-collector-email-dns.manifest.json`, which the binary prints with `--describe`: every field the collector can write, with its label, summary, kind, topic and level, the vendor page that explains it where one does, and for each level the question it answers and the access it needs, from `docs/schema/levels.json`.

## v0.3.3

- The collector is built on epack v0.12.2.
