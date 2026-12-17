# toctoucheck

Audit source text for time-of-check/time-of-use (TOCTOU) race shapes:

- Node/JS existence check paired with a file operation nearby
- Python existence check paired with a file operation nearby
- native `open(O_CREAT)` without `O_EXCL`
- insecure temp-name APIs (`tempfile.mktemp`, `tmpnam`, `mktemp`)
- hardcoded predictable `/tmp/<name>` paths
- self-declared examples/fixtures

## Run

Node 20+, no dependencies:

```sh
node bin/toctoucheck.js check <file>
node bin/toctoucheck.js check <file> --json --fail-on-high
node bin/toctoucheck.js rules
```

## Rules

| id | severity | fires when |
|---|---|---|
| T001 | high | a line with `existsSync`/`exists`/`accessSync`/`access` is within 5 lines of `readFile`/`writeFile`/`unlink`/`rename`/`open`/`createReadStream`/`createWriteStream`/`chmod` |
| T002 | high | a line with `os.path.exists`/`isfile`/`isdir`/`islink`/`os.access`/`Path(...).exists` is within 5 lines of `open(`/`os.remove`/`os.rename`/`shutil.`/`Path.read_text` etc. |
| T003 | medium | `O_CREAT` appears on a non-comment line without `O_EXCL` |
| T004 | medium | `tempfile.mktemp(`, `tmpnam(`, or `mktemp(` appears |
| T005 | medium | a string literal is a hardcoded `/tmp/<name>` path |
| T006 | low | file declares itself an example / fixture |

`#`, `//`, `/*`, `*` comment lines and `toctoucheck:ignore` lines are skipped
by line-scoped rules. T001/T002 pair check lines with file-op lines within 5
lines in either direction.

Scoring: 100 minus 10 per high, 5 per medium, 2 per low, floored at 0.
`pass` is false when any high finding exists.

## Example

```sh
$ node bin/toctoucheck.js check examples/sloppy.js
toctoucheck toctoucheck/report/v1 lines=8
score=73 high=1 medium=3 low=1 pass=false
```

## Tests

```sh
npm test
```

15 tests cover each rule's firing and non-firing case, comment exemptions,
multi-finding aggregation, scoring, formatting, and rule listing.

## Limits

- Reads text with line-scoped regexes — nothing runs, no file is touched, no
  filesystem API is called.
- Cannot track a path variable across functions or know if a helper performs
  the open atomically internally.
- T001/T002 only pair checks and ops within 5 lines; distant or scattered
  code needs manual review.
- A clean report means "no obvious TOCTOU shape", not "the code is race-free".

## License

MIT
