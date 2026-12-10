# Example detector: regex phrases

Flags text matching phrases common in prompt-injection attempts (see
[`patterns.txt`](patterns.txt)), with score 1 on any match. It exists to show
the detector protocol and how a score reaches a policy rule. **A phrase list
is not a defence**: rewording evades it.

```sh
go build -o bin/detector-regex ./examples/detector-regex
```

```yaml
detectors:
  - name: phrases
    exec: {command: ["bin/detector-regex", "-patterns", "examples/detector-regex/patterns.txt"]}
    on_error: quarantine
policy:
  rules:
    - name: injection-phrases
      when: detectors.phrases.score >= 0.5
      action: quarantine
```

Or run it once as a server (`bin/detector-regex -http 127.0.0.1:7070`) and
use `http: {url: "http://127.0.0.1:7070/"}`. The protocol is in
[docs/config.md](../../docs/config.md#detectors).
