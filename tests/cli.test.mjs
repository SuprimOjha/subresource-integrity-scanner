import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";

const cli = path.resolve("dist/index.js");
test("fails when an external script has no integrity attribute", async () => {
  const root = await mkdtemp(path.join(tmpdir(), "sri-scan-"));
  try {
    await writeFile(path.join(root, "index.html"), '<script src="https://cdn.example.test/app.js"></script>');
    const run = spawnSync(process.execPath, [cli, root], { encoding: "utf8" });
    assert.equal(run.status, 1);
    assert.match(run.stdout, /MISSING SRI/);
  } finally { await rm(root, { recursive: true, force: true }); }
});

test("passes local scripts and external scripts with an SRI token", async () => {
  const root = await mkdtemp(path.join(tmpdir(), "sri-scan-"));
  try {
    await mkdir(path.join(root, "nested"));
    const digest = Buffer.alloc(48).toString("base64");
    await writeFile(path.join(root, "nested", "index.htm"), `<script src="/local.js"></script><script src="https://cdn.example.test/app.js" integrity="sha384-${digest}"></script>`);
    const run = spawnSync(process.execPath, [cli, root, "--quiet"], { encoding: "utf8" });
    assert.equal(run.status, 0);
    assert.equal(run.stdout.trim(), "PASS");
  } finally { await rm(root, { recursive: true, force: true }); }
});
