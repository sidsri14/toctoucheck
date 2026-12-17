import test from "node:test";
import assert from "node:assert/strict";
import {
  auditText,
  countBySeverity,
  scoreOf,
  formatReport,
  ruleSummary,
} from "../src/index.js";

const ids = (text) => auditText(text).findings.map((f) => f.rule).sort();
const hit = (text, id) => ids(text).filter((r) => r === id).length;

const clean = () => `const fs = require("fs");
function writeOnce(path, data) {
  const fd = fs.openSync(path, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600);
  try {
    fs.writeSync(fd, data);
  } finally {
    fs.closeSync(fd);
  }
}`;

test("atomic O_CREAT|O_EXCL write produces no findings", () => {
  const report = auditText(clean());
  assert.equal(report.findings.length, 0, JSON.stringify(report.findings));
  assert.equal(report.score, 100);
  assert.equal(report.pass, true);
});

test("T001 flags Node existsSync followed by readFileSync", () => {
  const bad = `if (fs.existsSync(path)) {
  fs.readFileSync(path);
}`;
  assert.equal(hit(bad, "T001"), 1);
  assert.equal(hit(clean(), "T001"), 0);
});

test("T001 flags bare exists() paired with writeFile", () => {
  const bad = `if (exists(p)) fs.writeFileSync(p, data);`;
  assert.equal(hit(bad, "T001"), 1);
  assert.equal(hit(clean(), "T001"), 0);
});

test("T002 flags Python os.path.exists followed by open", () => {
  const bad = `if os.path.exists(path):
    with open(path) as f:
        data = f.read()`;
  assert.equal(hit(bad, "T002"), 1);
  assert.equal(hit(clean(), "T002"), 0);
});

test("T002 flags Path.exists paired with read_text", () => {
  const bad = `if Path(p).exists():
    text = Path(p).read_text()`;
  assert.equal(hit(bad, "T002"), 1);
  assert.equal(hit(clean(), "T002"), 0);
});

test("T003 flags O_CREAT without O_EXCL", () => {
  assert.equal(hit(`fd = os.open(p, os.O_CREAT | os.O_WRONLY, 0o600)`, "T003"), 1);
  assert.equal(hit(`fd = os.open(p, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)`, "T003"), 0);
  assert.equal(hit(clean(), "T003"), 0);
});

test("T004 flags tempfile.mktemp and tmpnam", () => {
  assert.equal(hit(`tmp = tempfile.mktemp(suffix=".json")`, "T004"), 1);
  assert.equal(hit(`char *p = tmpnam(NULL);`, "T004"), 1);
  assert.equal(hit(clean(), "T004"), 0);
});

test("T005 flags hardcoded /tmp path literal", () => {
  assert.equal(hit(`const log = "/tmp/app.log";`, "T005"), 1);
  assert.equal(hit(`const out = '/tmp/cache.bin';`, "T005"), 1);
  assert.equal(hit(clean(), "T005"), 0);
});

test("T006 flags self-declared examples", () => {
  assert.equal(hit(`// EXAMPLE ONLY - DO NOT USE`, "T006"), 1);
  assert.equal(hit(clean(), "T006"), 0);
});

test("commented lines stay silent for line rules", () => {
  assert.equal(hit(`// if (fs.existsSync(p)) { fs.readFileSync(p); }`, "T001"), 0);
  assert.equal(hit(`# fd = os.open(p, os.O_CREAT)`, "T003"), 0);
  assert.equal(hit(`// const log = "/tmp/app.log";`, "T005"), 0);
});

test("one file can raise several findings", () => {
  const bad = `if (fs.existsSync(path)) {
  fs.readFileSync(path);
}
const fd = fs.openSync(p, fs.constants.O_CREAT | fs.constants.O_WRONLY, 0o644);
const log = "/tmp/app.log";
// EXAMPLE ONLY - DO NOT USE`;
  const report = auditText(bad);
  const rules = report.findings.map((f) => f.rule).sort();
  assert.ok(rules.includes("T001"));
  assert.ok(rules.includes("T003"));
  assert.ok(rules.includes("T005"));
  assert.ok(rules.includes("T006"));
  assert.equal(report.pass, false);
  assert.equal(report.score, 100 - 10 - 5 - 5 - 2);
});

test("scoring and counts follow severity weights", () => {
  assert.equal(scoreOf([]), 100);
  assert.equal(scoreOf([{ severity: "high" }]), 90);
  assert.equal(scoreOf([{ severity: "medium" }, { severity: "low" }]), 93);
  assert.deepEqual(countBySeverity([{ severity: "high" }, { severity: "medium" }]), { high: 1, medium: 1, low: 0 });
});

test("formatReport names the rule and the fix", () => {
  const text = formatReport(auditText(`const log = "/tmp/app.log";`));
  assert.match(text, /T005/);
  assert.match(text, /fix:/);
});

test("ruleSummary lists six rules in order", () => {
  const rules = ruleSummary();
  assert.equal(rules.length, 6);
  assert.deepEqual(rules.map((r) => r.id), ["T001", "T002", "T003", "T004", "T005", "T006"]);
});

test("invalid input throws", () => {
  assert.throws(() => auditText(42), TypeError);
  assert.throws(() => auditText(null), TypeError);
});
