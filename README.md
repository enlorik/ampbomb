# ampbomb

### algorithmic complexity

```
$ ampbomb scan examples/cve-demo --format markdown
# ampbomb findings

## redos.catastrophic-backtracking (high)
- file: `examples/cve-demo/actor.py:12`
- confidence: high
- regex `(.*) <(.*?)>` (python) is vulnerable to catastrophic backtracking, attack string: '........................................!'
```

## Install

```
pip install ampbomb
ampbomb scan .
```

## GitHub Action

```yaml
- uses: enlorik/ampbomb@v1
  with:
    path: "."
    format: "sarif"
    fail-on-severity: "high"
```

## Checks

- **ReDoS** — catastrophic regex backtracking across Python, JS/TS, Go, Rust, Ruby, and Java
- **decompression bombs** — unbounded gzip/zip/bz2/xz/brotli/zstd decompression
- **YAML billion-laughs** — unguarded anchor/alias expansion in `yaml.load`/`safe_load`
- **recursive-depth** — unbounded recursion with no depth guard, off by default (`--experimental-recursive-depth` to opt in)

## Check status

| Check | Default | Notes |
| --- | --- | --- |
| ReDoS | enabled | Original dogfooding run against ~24 real repos found an 87% false-positive rate: the automata verifier's own synthesized attack strings often didn't reproduce any real slowdown. Fixed by replaying the exact reported string against the real engine before trusting it, with a generic shape sweep as a second attempt — and when *neither* empirically confirms it, the finding is kept but downgraded to `confidence: low` instead of silently dropped (dropping outright would also have erased the real GitPython CVE in `examples/cve-demo`, whose underlying verdict is correct but whose synthesized PoC string is too weak to prove it). Re-dogfooded against a fresh batch of 24 real repos (requests, jinja, black, pydantic, fastapi, scrapy, celery, sqlalchemy, moment, js-yaml, lodash, axios, express, eslint, prettier, zod, etc.) after the fix: 88 findings came back, and only 1 of them was `confidence: high` — the other 87 were `confidence: low`. That one high-confidence finding checked out as a real vulnerability, but the fix is only a partial win: hand-triaging a 34-finding sample of the low-confidence set still found a ~91% false-positive rate, statistically no better than the original 87%. It also surfaced a second problem — 3 of those "false positives" turned out to be genuine quadratic/cubic blowups once tested with longer attacker strings than the check's own 5,000-character/1.5-second confirmation attempt tries, meaning the low-confidence downgrade is currently burying some real findings alongside the noise. No crashes or hangs during the scan itself. Confidence tiering is a correctness improvement (nothing gets silently dropped anymore) but not yet a precision fix — the confirmation attempt's sensitivity needs a closer look in a follow-up. |
| decompression bombs | enabled | |
| YAML billion-laughs | enabled | |
| recursive-depth | **disabled** (`--experimental-recursive-depth` to opt in) | Dogfooded against ~24 real repos (requests, jinja, black, moment.js, js-yaml, etc). 10 of 15 manually triaged findings were false positives (shrinking-input recursion, a local import shadowing the enclosing function's own name, a bogus mutual-recursion edge, and depth guards stored on an object field rather than a local variable all went unrecognized) — a 2-in-3 false-positive rate, above the bar for on-by-default. |
