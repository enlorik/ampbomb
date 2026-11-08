# ampbomb

Early build in progress.

## Check status

| Check | Default | Notes |
| --- | --- | --- |
| ReDoS | enabled | |
| decompression bombs | enabled | |
| YAML billion-laughs | enabled | |
| recursive-depth | **disabled** (`--experimental-recursive-depth` to opt in) | Dogfooded against ~20 real repos (requests, jinja, black, moment.js, js-yaml, etc). 10 of 15 manually triaged findings were false positives (shrinking-input recursion, a local import shadowing the enclosing function's own name, a bogus mutual-recursion edge, and depth guards stored on an object field rather than a local variable all went unrecognized) — a 2-in-3 false-positive rate, above the bar for on-by-default. |
