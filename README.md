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
- **recursive-depth** — unbounded recursion with no depth guard (`--experimental-recursive-depth`)
