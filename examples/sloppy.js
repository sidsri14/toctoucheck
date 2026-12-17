if (fs.existsSync(path)) {
  fs.readFileSync(path);
}
const fd = fs.openSync(p, fs.constants.O_CREAT | fs.constants.O_WRONLY, 0o644);
const tmp = tempfile.mktemp(suffix=".json");
const log = "/tmp/app.log";
// EXAMPLE ONLY - DO NOT USE
