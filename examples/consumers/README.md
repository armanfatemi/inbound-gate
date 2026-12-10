# Consumer examples

Minimal agent endpoints in [Go](go/main.go), [TypeScript](typescript/consumer.ts)
and [Python](python/consumer.py), standard library only. Each:

1. verifies `X-Gate-Signature` over the raw body, with a 5-minute tolerance
   and any of several secrets (for rotation), using a constant-time compare;
2. builds a prompt with fixed instructions first and each untrusted field
   after them as marked data carrying its author and trust, escaping anything
   that would close the data block early;
3. answers 200 only after it has the envelope, so the gate retries otherwise.

```sh
export GATE_DELIVERY_SECRET=dev-delivery-secret
python3 examples/consumers/python/consumer.py
node examples/consumers/typescript/consumer.ts   # Node.js 23.6 or later
go run ./examples/consumers/go
```

All listen on `127.0.0.1:3000/events` (`PORT` changes the port). `go test
./examples/consumers/...` runs all three against envelopes signed by the Go
package, including tampered, stale and wrong-key signatures; the TypeScript
and Python tests skip if `node` or `python3` is missing.

Marking text as data lowers the odds that a model follows instructions in it;
it does not remove them. Give the agent only the tools and credentials it
needs for events from low-trust authors.
