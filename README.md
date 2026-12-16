# apifuzz

**API fuzzing and stress testing from an OpenAPI spec, in one Go binary.**

`apifuzz` reads an OpenAPI 3 document and generates hostile requests for every operation: boundary values, wrong types, malformed JSON and oversized input. It sends them concurrently to a live target and measures how the target behaves. When the run ends it writes a self-contained **HTML report** and a machine-readable **JSON report**. Each report lists latency percentiles, error rates, timeouts, latency spikes and memory growth, and gives a one-line command that reproduces each finding.

The report works offline and every run can be repeated exactly with its seed. This fits verification and validation work in isolated test labs.

![apifuzz HTML report: run summary, KPI tiles and latency histogram](docs/report-overview.png)

*The HTML report from a 20-second run against the bundled demo target ([full page](docs/report-full.png)).*

```text
$ make demo
...
run summary
  requests       24380
  error rate     9.78%
  server errors  2021
  timeouts       252
  throughput     754.3 req/s
  p50 20.1ms   p95 202.23ms   p99 327.65ms

anomalies: 11 (top 10)
  SEVERITY  KIND           ENDPOINT         DESCRIPTION
  critical  server_error   GET /items/{id}  HTTP 500 on GET /items/{id} (boundary)
  critical  server_error   POST /users      HTTP 500 on POST /users (malformed)
  high      timeout        GET /search      Timeout on GET /search (overflow)
  high      memory_growth  -                memory grew from 145.75 MiB to 345.66 MiB after warm-up (+137%, 8.23 MiB/s sustained)
```

## Features

- **Spec-driven generation.** Parameters (path, query, header) and JSON bodies come from the OpenAPI schema. `$ref`, `minimum`/`maximum`, `maxLength`, `enum`, `required`, nested objects and arrays are all supported.
- **Five mutation families**, each case labelled and identified:

  | Category | Examples |
  |---|---|
  | `valid` | A schema-conforming baseline request |
  | `boundary` | `min-1`, `max+1`, `0`, `-1`, `MaxInt64`, `MinInt64`, `1e308`, `NaN`, empty string, `maxLength+1`, 1000-item arrays |
  | `type` | A string where a number is expected, `null`, an array or an object in place of a scalar |
  | `malformed` | Truncated JSON, trailing comma, single quotes, a missing required field, a duplicate key, the wrong `Content-Type`, 10 000-level nesting |
  | `overflow` | A 1 MiB body string (64 KiB in query/header, 8 KiB in path), Unicode/RTL, NUL bytes, format strings, path traversal, a 400-digit integer |
- **Binary protocol fuzzing.** `apifuzz tcp` describes a binary frame in a JSON template, generates deterministic valid, boundary, malformed and overflow frames (including length-field lies, bit flips, truncation, 64 KiB payloads and numeric-field values combined with empty/1-byte payloads), sends them over TCP and writes the same JSON/HTML reports.

- **High-concurrency engine.** A worker pool of goroutines with a global rate limit (`--rate`), a per-request timeout and a run duration (`--duration`). A single collector goroutine gathers results, so the hot path needs no lock. Ctrl-C still writes a partial report.
- **Anomaly detection:**
  - HTTP 5xx responses.
  - Timeouts.
  - Transport errors: connection reset, EOF, connection refused.
  - Latency spikes, where latency exceeds `p95 × k`.
  - Sustained memory growth: a least-squares slope after warm-up, read from the Docker Engine API or `/proc/<pid>`.
- **Reproducible.** The same `--seed` always produces the same cases. Every anomaly carries an `apifuzz replay ...` command that resends exactly that request.
- **CI-friendly.** `--fail-on high` makes the process exit with code `2` when a finding at or above that severity is found.
- **Offline HTML report.** A single file with inline CSS and SVG charts. It loads nothing from the network and supports a dark color scheme.

## Architecture

```mermaid
flowchart LR
    CLI["cmd/apifuzz<br/>cobra CLI<br/>run · replay · list"]
    SPEC["internal/spec<br/>OpenAPI 3 loader<br/>(kin-openapi)"]
    GEN["internal/generator<br/>valid · boundary · type<br/>malformed · overflow<br/>(seeded, deterministic)"]
    TCPF["internal/tcpfuzz<br/>binary frame templates<br/>valid · boundary · malformed · overflow<br/>(seeded, deterministic)"]
    RUN["internal/runner<br/>worker pool<br/>rate limit · timeouts"]
    MON["internal/monitor<br/>Docker stats / /proc RSS"]
    ANA["internal/analyzer<br/>percentiles · error rates<br/>anomaly rules"]
    REP["internal/report<br/>report.json · report.html"]
    TGT[("Target API")]

    CLI --> SPEC --> GEN --> RUN
    CLI --> TCPF
    RUN <-->|HTTP| TGT
    TCPF <-->|TCP| TGT
    MON -.->|memory samples| TGT
    RUN -->|results| ANA
    TCPF -->|results| ANA
    MON -->|samples| ANA
    ANA --> REP
```

All packages communicate only through the types in [`internal/model`](internal/model/types.go), for example `Endpoint`, `FuzzCase`, `Result` and `Report`. Each stage can therefore be tested in isolation.

| Package | Responsibility |
|---|---|
| `internal/spec` | Load and validate OpenAPI, flatten operations into `[]Endpoint` |
| `internal/generator` | Produce `[]FuzzCase` per endpoint; RNG seeded by `seed` + endpoint + category |
| `internal/runner` | Run the cases concurrently; classify transport errors |
| `internal/tcpfuzz` | Load binary frame templates, generate seeded mutations and send frames over TCP; classify transport errors |
| `internal/monitor` | Sample target memory (Docker Engine API over the unix socket, no SDK; or `/proc`) |
| `internal/analyzer` | Compute statistics, a histogram and anomalies, sorted by severity |
| `internal/report` | Write the JSON report and the embedded `html/template` report |
| `target/` | A **deliberately buggy** demo service used to show what the fuzzer finds |

## Quick start

### Docker (no Go toolchain needed)

```bash
make demo            # builds both images, fuzzes the target for 30s
xdg-open reports/report.html
```

`make demo` runs the bundled buggy target and the fuzzer with Docker Compose. The fuzzer runs as your user with the Docker socket's group, so it can read container memory stats without root.

### Local

Requires Go 1.26+.

```bash
make demo-local      # builds both binaries, fuzzes the target for 20s with memory monitoring
```

Or step by step:

```bash
make build                                   # -> bin/apifuzz
go build -o bin/target ./target
ADDR=:8080 bin/target & TARGET_PID=$!        # buggy demo API on :8080
bin/apifuzz run --spec target/openapi.yaml --target http://localhost:8080 \
  --concurrency 50 --duration 30s --timeout 1s --seed 42 \
  --watch-pid "$TARGET_PID" --out reports/local
kill "$TARGET_PID"
```

## Usage

```text
apifuzz run      Generate cases from a spec and fuzz a target
apifuzz list     List generated case IDs without sending anything
apifuzz replay   Send one generated case once
apifuzz tcp      Fuzz binary TCP protocols described by a frame template
apifuzz version  Print the version
```

### `apifuzz run`

| Flag | Default | Description |
|---|---|---|
| `--spec` | *(required)* | OpenAPI 3 file (YAML or JSON) |
| `--target` | `http://localhost:8080` | Base URL of the system under test |
| `--concurrency` | `50` | Number of worker goroutines |
| `--rate` | `0` | Max requests/s across all workers (`0` = unlimited) |
| `--timeout` | `2s` | Per-request timeout |
| `--duration` | `0` | Repeat the case set until this much time has passed (`0` = send each case once) |
| `--seed` | `0` | Generation seed; `0` derives a seed from the clock and prints it |
| `--categories` | all | Comma-separated subset of `valid,boundary,type,malformed,overflow` |
| `--endpoint` | | Only fuzz endpoints whose `METHOD /path` contains this substring |
| `--watch-container` | | Docker container to sample memory from |
| `--watch-pid` | | Local process to sample memory from (Linux) |
| `--mem-interval` | `500ms` | Memory sampling interval |
| `--latency-k` | `3` | Latency spike threshold multiplier (`p95 × k`) |
| `--fail-on` | `none` | Exit `2` if an anomaly of at least this severity is found |
| `--out` | `reports` | Output directory for `report.json` and `report.html` |
| `--quiet` | | Disable the live progress line |

### Reproducing a finding

Each anomaly in the report includes a command that resends exactly that request:

```bash
apifuzz replay --spec target/openapi.yaml --target http://localhost:8080 \
  --seed 42 --case 'POST /users#boundary#6' -v
```

### Using it in CI

```yaml
- run: apifuzz run --spec api.yaml --target http://localhost:8080 --duration 60s --fail-on high
- uses: actions/upload-artifact@v4
  with: { name: fuzz-report, path: reports/ }
```

## Binary protocol fuzzing (apifuzz tcp)

`apifuzz tcp` applies the same generate → send → analyze → report pipeline to raw TCP protocols. A JSON template describes the fields of one request frame in wire order and how to read a response frame. Mutations are materialized as deterministic `FuzzCase` values, sent concurrently over TCP, classified as `timeout`, `eof`, `conn_reset`, `conn_refused` or `other`, and written to `report.json` and `report.html` like HTTP runs.

The demo template [`target/protocol.json`](target/protocol.json) describes a 6-byte header followed by a payload:

```json
{
  "name": "demo",
  "fields": [
    {"name": "magic", "kind": "bytes", "hex": "af5c", "role": "magic"},
    {"name": "version", "kind": "uint8", "value": 1},
    {"name": "type", "kind": "uint8", "value": 2, "values": [1, 2, 3]},
    {"name": "length", "kind": "uint16be", "role": "length", "of": "payload"},
    {"name": "payload", "kind": "bytes", "text": "hello", "role": "payload"}
  ],
  "response": {
    "headerSize": 6,
    "lengthOffset": 4,
    "lengthKind": "uint16be"
  }
}
```

- **Kinds:** `uint8`, `uint16be`, `uint32be` (big-endian unsigned integers with a `value`) and `bytes` (literal `hex` or `text`).
- **Roles:** `magic` marks a fixed byte sequence that malformed mutations corrupt; `length` is a numeric field whose value is computed automatically from its `of` target unless overridden; `payload` marks the variable-length body used by payload-size, overflow and combination mutations.
- **`values`:** optional enum-like list on uint8 fields (for example `"values": [1, 2, 3]` on `type`). Every listed value is tried in addition to the generic numeric boundary values.
- **Response spec:** `headerSize` is the number of header bytes to read; `lengthOffset` and `lengthKind` locate the payload-length field inside that header. The runner reads exactly that many payload bytes and classifies transport errors.

TCP mutation families (all deterministic for a given `--seed` and template):

| Category | Examples |
|---|---|
| `valid` | The unmodified template frame |
| `boundary` | Length field `0`, `1`, actual−1, actual+1 and max; payload sizes 511, 512, 513 and 4096 with correct length; numeric field values `0`, `1`, max−1, max and every `values` entry; every numeric value combined with an empty (length 0) and a 1-byte payload, e.g. `type = 3 with empty payload` |
| `malformed` | Magic byte corruption, truncated header/payload, single-bit flips, multi-byte corruption, two concatenated frames, a length field that lies by claiming 100 more bytes than sent |
| `overflow` | 65535-byte and 64 KiB (65536-byte) payloads, 8 KiB of random garbage |

Example commands:

```bash
make demo-tcp                                     # start the demo target and fuzz its TCP protocol

apifuzz tcp list --template target/protocol.json --seed 42
apifuzz tcp run --template target/protocol.json --target 127.0.0.1:9090 \
  --seed 42 --duration 15s --timeout 500ms --out reports/tcp
apifuzz tcp replay --template target/protocol.json --target 127.0.0.1:9090 \
  --seed 42 --case 'TCP demo#boundary#37'
```

`apifuzz tcp run` accepts the same concurrency, rate, timeout, duration, seed, categories, fail-on and quiet flags as the HTTP `run` command. Each TCP anomaly embeds an `apifuzz tcp replay ...` reproduce command.

## The demo target

[`target/`](target/main.go) is a small `net/http` service plus a binary TCP demo on `:9090` (described by [`target/protocol.json`](target/protocol.json)), each with intentional defects marked `BUG(intentional):` in the code. The fuzzers are expected to find all of them:

| Endpoint | Defect | Found as |
|---|---|---|
| `POST /users` | Integer overflow on large `age`; nil dereference when `name` is missing | `server_error` (boundary, type, malformed) |
| `GET /items/{id}` | No bounds check on the array index | `server_error` (boundary) |
| `GET /search` | O(n²) processing of `q` | `timeout`, `latency_spike` (overflow) |
| `POST /upload` | Every upload is retained forever | `memory_growth` |
| `TCP ECHO` | Payloads larger than 512 bytes overflow a fixed-size `[512]byte` buffer (slice bounds panic closes the connection) | `transport_error` (eof) |
| `TCP length` | A length field that claims more bytes than are sent makes the server wait forever in `io.ReadFull` | `timeout` |
| `TCP STORE` | An empty payload panics on `payload[0]` and closes the connection | `transport_error` (eof) |

## Development

```bash
make help       # list targets
make lint       # go vet + gofmt check
make test       # go test -race -cover ./...
make cover      # coverage profile and per-function totals
```

Unit test coverage per package:

| Package | Coverage |
|---|---|
| cmd/apifuzz | 85% |
| analyzer | 94% |
| spec | 87% |
| monitor | 86% |
| report | 85% |
| tcpfuzz | 88% |
| generator | 80% |
| runner | 80% |

The runner tests use `httptest` servers to check concurrency limits, rate limiting, timeout and connection-refused classification, and exactly-once delivery. They pass under the race detector.

[CI](.github/workflows/ci.yml) runs lint and the tests, then builds the images and runs the full Docker demo. The resulting report is uploaded as a build artifact.

## Scope and safety

`apifuzz` is meant for systems you own or are explicitly authorized to test. It deliberately sends malformed and heavy traffic. Do not point it at third-party services.

## Roadmap

- Response schema validation (flag `2xx` responses that violate the documented schema)
- Coverage-guided case prioritization
