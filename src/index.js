// Audit source text for time-of-check/time-of-use (TOCTOU) race shapes:
//   - Node/JS existence check paired with a file operation nearby
//   - Python existence check paired with a file operation nearby
//   - native open(O_CREAT) without O_EXCL
//   - insecure temp-name APIs (tempfile.mktemp, tmpnam)
//   - hardcoded predictable /tmp/<name> paths
//   - self-declared examples/fixtures
//
// Line-scoped regexes over text — nothing runs, no file is touched, no
// filesystem API is called. A clean report means "no obvious TOCTOU shape",
// not "the code is race-free".
//

const WEIGHT = { high: 10, medium: 5, low: 2 };

const linesWith = (text, re) => {
  const hits = [];
  text.split(/\r?\n/).forEach((line, i) => {
    try {
      if (re.test(line)) hits.push(i + 1);
    } catch { /* ignore */ }
  });
  return hits;
};

const lineOf = (text, n) => String(text).split(/\r?\n/)[n - 1] || "";
const commentLine = (line) =>
  /^\s*(#|\/\/|\/\*|\*)/.test(line) || /toctoucheck:ignore/i.test(line);
const filtered = (text, re) =>
  linesWith(text, re).filter((n) => !commentLine(lineOf(text, n)));
const fmtLines = (hits) => `line(s) ${hits.slice(0, 6).join(", ")}`;

const pairWithin = (text, checkRe, opRe, span) => {
  const checks = linesWith(text, checkRe).filter((n) => !commentLine(lineOf(text, n)));
  const ops = linesWith(text, opRe).filter((n) => !commentLine(lineOf(text, n)));
  const pairs = [];
  for (const a of checks) {
    for (const b of ops) {
      if (Math.abs(a - b) <= span) pairs.push([a, b]);
    }
  }
  return pairs;
};

export const RULES = [
  {
    id: "T001",
    severity: "high",
    title: "Node existence check paired with file operation",
    test(ctx) {
      const checkRe = /\b(?:fs\.)?(?:existsSync|exists|accessSync|access)\s*\(/;
      const opRe = /\b(?:fs\.)?(?:readFileSync|readFile|writeFileSync|writeFile|unlinkSync|unlink|renameSync|rename|openSync|open|createReadStream|createWriteStream|chmodSync|chmod)\s*\(/;
      const pairs = pairWithin(ctx.text, checkRe, opRe, 5);
      if (!pairs.length) return null;
      const shown = pairs.slice(0, 4).map(([a, b]) => `${a}/${b}`);
      return `check and file op within 5 lines (line pairs ${shown.join(", ")})`;
    },
    fix: "Open the file once and act on the handle (fd) instead of check-then-open; use O_CREAT|O_EXCL for exclusive creation and fstat on the open handle.",
  },
  {
    id: "T002",
    severity: "high",
    title: "Python existence check paired with file operation",
    test(ctx) {
      const checkRe = /\b(?:os\.path\.(?:exists|isfile|isdir|islink)|os\.access|Path\([^)]*\)\.exists|\.exists\s*\()/;
      const opRe = /\b(?:open\s*\(|os\.(?:remove|unlink|rename|replace|chmod|chown|open)\s*\(|shutil\.|Path\([^)]*\)\.(?:read_text|write_text|unlink|rename)\b)/;
      const pairs = pairWithin(ctx.text, checkRe, opRe, 5);
      if (!pairs.length) return null;
      const shown = pairs.slice(0, 4).map(([a, b]) => `${a}/${b}`);
      return `check and file op within 5 lines (line pairs ${shown.join(", ")})`;
    },
    fix: "Use os.open with O_CREAT|O_EXCL or a single open() inside try/except; operate on the returned file descriptor and avoid path re-resolution.",
  },
  {
    id: "T003",
    severity: "medium",
    title: "File created with O_CREAT but without O_EXCL",
    test(ctx) {
      const hits = linesWith(ctx.text, /\bO_CREAT\b/).filter((n) => {
        const line = lineOf(ctx.text, n);
        return !commentLine(line) && !/\bO_EXCL\b/.test(line);
      });
      return hits.length ? fmtLines(hits) : null;
    },
    fix: "Add O_EXCL (and O_NOFOLLOW where available) so creation fails if the path already exists; a pre-existing symlink can redirect the write.",
  },
  {
    id: "T004",
    severity: "medium",
    title: "Insecure temporary-name API",
    test(ctx) {
      const hits = filtered(ctx.text, /\b(?:tempfile\.mktemp|tmpnam|mktemp)\s*\(/);
      return hits.length ? fmtLines(hits) : null;
    },
    fix: "Use tempfile.mkstemp / tempfile.NamedTemporaryFile or fs.mkdtemp — they create the file atomically with a random name instead of returning a racy name.",
  },
  {
    id: "T005",
    severity: "medium",
    title: "Hardcoded predictable /tmp path",
    test(ctx) {
      const hits = filtered(ctx.text, /['"]\/tmp\/[\w.-]+['"]/);
      return hits.length ? fmtLines(hits) : null;
    },
    fix: "Create a private directory with mkdtemp/mkstemp and use that, or write inside a per-user runtime dir; shared /tmp names are predictable and hijackable.",
  },
  {
    id: "T006",
    severity: "low",
    title: "Example marker suggests fixture, not live code",
    test(ctx) {
      if (/EXAMPLE ONLY|DO NOT USE|SAMPLE (FILE|RULES?|RACE)|TEST ONLY|FIXTURE ONLY/i.test(ctx.text)) {
        return "file declares itself an example";
      }
      return null;
    },
    fix: "Confirm before ignoring: examples copy-pasted into services keep live-looking race holes that tests never exercise.",
  },
];

export function auditText(text, options = {}) {
  if (typeof text !== "string") throw new TypeError("text must be a string");
  const ctx = { text, files: options.files || null };
  void ctx.files;
  const findings = [];
  for (const rule of RULES) {
    let message = null;
    try {
      message = rule.test(ctx);
    } catch {
      message = null;
    }
    if (message) {
      findings.push({ rule: rule.id, severity: rule.severity, title: rule.title, message, fix: rule.fix });
    }
  }
  return {
    schema: "toctoucheck/report/v1",
    lines: text.split(/\r?\n/).length,
    findings,
    counts: countBySeverity(findings),
    score: scoreOf(findings),
    pass: findings.every((f) => f.severity !== "high"),
  };
}

export function countBySeverity(findings) {
  const counts = { high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] ?? 0) + 1;
  return counts;
}

export function scoreOf(findings) {
  const penalty = findings.reduce((sum, f) => sum + (WEIGHT[f.severity] ?? 0), 0);
  return Math.max(0, 100 - penalty);
}

export function formatReport(report) {
  const lines = [
    `toctoucheck ${report.schema} lines=${report.lines}`,
    `score=${report.score} high=${report.counts.high} medium=${report.counts.medium} low=${report.counts.low} pass=${report.pass}`,
  ];
  for (const f of report.findings) {
    lines.push(`${f.severity.toUpperCase()} ${f.rule} ${f.title}`);
    lines.push(`  why: ${f.message}`);
    lines.push(`  fix: ${f.fix}`);
  }
  if (report.findings.length === 0) lines.push("no findings");
  return lines.join("\n");
}

export function ruleSummary() {
  return RULES.map((r) => ({ id: r.id, severity: r.severity, title: r.title }));
}
