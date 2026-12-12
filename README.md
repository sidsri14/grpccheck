# grpccheck

Audit gRPC service text (proto files, server wiring) for the exposures that
turn an internal API into a public one: plaintext h2c listeners, server
reflection left on, mutating RPCs with no auth interceptor, unbounded
message sizes, open health checks, verbose error details, and streams with
no flow control.

## Run

Node 20+, no dependencies:

```sh
node bin/grpccheck.js check <server.py>
node bin/grpccheck.js check <file> --json --fail-on-high
node bin/grpccheck.js rules
```

## Rules

| id | severity | fires when |
|---|---|---|
| R001 | high | insecure/h2c/plaintext listener (non-localhost) |
| R002 | high | server reflection enabled |
| R003 | high | Create/Update/Delete-style RPCs with no interceptor/auth vocabulary |
| R004 | medium | server wiring with no message-size bound |
| R005 | medium | health service with no auth scoping |
| R006 | medium | stack traces / rich details in error responses |
| R007 | low | streaming RPC with no flow/backpressure vocabulary |
| R008 | low | file declares itself an example |

A `#` / `//` comment or `grpccheck:ignore` exempts line-scoped rules; TLS,
interceptor, limit, and auth vocabulary exempt the file-scoped ones.

Scoring: 100 minus 10 per high, 5 per medium, 2 per low, floored at 0.

## Example

```sh
$ node bin/grpccheck.js check examples/sloppy.py
score=78 high=2 medium=0 low=1 pass=false
HIGH   R001 line 1 — insecure port
HIGH   R002 line 2 — reflection on
LOW    R008 self-declared example
```

## Tests

```sh
npm test
```

14 tests cover each rule's firing and non-firing case (TLS servers stay
silent, allowlisted dispatch stays silent, validated ids stay silent),
multi-finding aggregation, scoring and formatting. The suite caught two real
bugs pre-package: R005 missed `HealthServicer` registrations and R006
missed `set_details` — both broadened, now regression tests.

## Limits

- Reads text with line-scoped regexes — no protoc, no server, no live calls.
- Cannot see middleware, gateways, or mesh policy compensating upstream.
- A clean report means no obvious exposure, not "service is safe".

## License

MIT
