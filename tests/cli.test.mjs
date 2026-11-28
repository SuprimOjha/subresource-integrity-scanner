import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";

const cli = path.resolve("dist/index.js");
async function withProject(run) {
  const root = await mkdtemp(path.join(tmpdir(), "sri-scan-"));
  try { await run(root); } finally { await rm(root, { recursive: true, force: true }); }
}
function execute(target, ...args) {
  return spawnSync(process.execPath, [cli, target, ...args], { encoding: "utf8" });
}

test("fails when an external HTML script has no integrity attribute", async () => withProject(async root => {
  await writeFile(path.join(root, "index.html"), '<script src="https://cdn.example.test/app.js"></script>');
  const run = execute(root);
  assert.equal(run.status, 1);
  assert.match(run.stdout, /MISSING INTEGRITY/);
}));

test("passes local scripts and external scripts with a valid SRI token", async () => withProject(async root => {
  await mkdir(path.join(root, "nested"));
  const digest = Buffer.alloc(48).toString("base64");
  await writeFile(path.join(root, "nested", "index.htm"), `<script src="/local.js"></script><script src="https://cdn.example.test/app.js" integrity="sha384-${digest}"></script>`);
  const run = execute(root, "--quiet");
  assert.equal(run.status, 0);
  assert.equal(run.stdout.trim(), "PASS");
}));

test("detects document.createElement script injection in JavaScript files", async () => withProject(async root => {
  await writeFile(path.join(root, "loader.js"), [
    'const script = document.createElement("script");',
    'script.src = "https://cdn.example.test/dynamic.js";',
    'document.head.appendChild(script);'
  ].join("\n"));
  const run = execute(root);
  assert.equal(run.status, 1);
  assert.match(run.stdout, /MISSING INTEGRITY/);
  assert.match(run.stdout, /dynamic\.js/);
  assert.match(run.stdout, /javascript/);
}));

test("detects dynamically assigned integrity metadata", async () => withProject(async root => {
  const digest = Buffer.alloc(64).toString("base64");
  await writeFile(path.join(root, "loader.mjs"), [
    'const script = document.createElement("script");',
    'script.setAttribute("src", "https://cdn.example.test/dynamic.js");',
    `script.setAttribute("integrity", "sha512-${digest}");`,
    'document.head.appendChild(script);'
  ].join("\n"));
  const run = execute(root, "--quiet");
  assert.equal(run.status, 0);
  assert.equal(run.stdout.trim(), "PASS");
}));

test("does not flag data URLs, blob URLs, or same-origin paths", async () => withProject(async root => {
  await writeFile(path.join(root, "index.html"), [
    '<script src="/assets/app.js"></script>',
    '<script src="data:text/javascript,alert(1)"></script>',
    '<script src="blob:https://example.test/id"></script>'
  ].join("\n"));
  const run = execute(root, "--quiet");
  assert.equal(run.status, 0);
  assert.equal(run.stdout.trim(), "PASS");
}));

test("supports JSON output", async () => withProject(async root => {
  await writeFile(path.join(root, "index.html"), '<script src="https://cdn.example.test/app.js"></script>');
  const run = execute(root, "--json");
  assert.equal(run.status, 1);
  const report = JSON.parse(run.stdout);
  assert.equal(report.scriptsFound, 1);
  assert.equal(report.findings[0].issue, "missing-integrity");
}));

test("returns an error for unsupported input files", async () => withProject(async root => {
  const file = path.join(root, "notes.txt");
  await writeFile(file, "not source");
  const run = execute(file);
  assert.equal(run.status, 2);
  assert.match(run.stderr, /Expected an HTML or JavaScript file/);
}));

test("reports malformed SRI digest metadata", async () => withProject(async root => {
  await writeFile(path.join(root, "index.html"), '<script src="https://cdn.example.test/app.js" integrity="sha384-not-a-valid-digest"></script>');
  const run = execute(root);
  assert.equal(run.status, 1);
  assert.match(run.stdout, /INVALID INTEGRITY/);
}));

test("detects dynamic scripts inside inline HTML script blocks", async () => withProject(async root => {
  await writeFile(path.join(root, "index.html"), [
    '<html><body><script>',
    'const remote = document.createElement("script");',
    'remote.src = "https://cdn.example.test/inline.js";',
    'document.head.appendChild(remote);',
    '</script></body></html>'
  ].join("\n"));
  const run = execute(root);
  assert.equal(run.status, 1);
  assert.match(run.stdout, /inline\.js/);
}));

test("runs the Rust N-API engine for HTML scanning", async () => withProject(async root => {
  await writeFile(path.join(root, "index.html"), '<script src="https://cdn.example.test/native.js"></script>');
  const run = execute(root, "--engine", "rust");
  assert.equal(run.status, 1);
  assert.match(run.stdout, /MISSING INTEGRITY/);
  assert.match(run.stdout, /native\\.js/);
}));
