# ampbomb

Early build in progress.

## Check status

| Check | Default | Notes |
| --- | --- | --- |
| ReDoS | enabled | Dogfooded against ~24 real repos. 13 of 15 manually triaged findings were false positives (anchored or single/double-quantifier patterns the automata verifier flagged even though the reported attack string didn't reproduce any slowdown against the real engine) — an 87% false-positive rate. Left enabled for now since this pass is validation-only, but this rate needs a closer look before any public launch. |
| decompression bombs | enabled | |
| YAML billion-laughs | enabled | |
| recursive-depth | **disabled** (`--experimental-recursive-depth` to opt in) | Dogfooded against ~24 real repos (requests, jinja, black, moment.js, js-yaml, etc). 10 of 15 manually triaged findings were false positives (shrinking-input recursion, a local import shadowing the enclosing function's own name, a bogus mutual-recursion edge, and depth guards stored on an object field rather than a local variable all went unrecognized) — a 2-in-3 false-positive rate, above the bar for on-by-default. |
