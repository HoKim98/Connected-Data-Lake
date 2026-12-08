import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const checker = fileURLToPath(new URL("check-console-topology.mjs", import.meta.url));
const model = new URL("../../../crates/wasm-direct-webui/assets/presentation.js", import.meta.url);
const run = (...args) => spawnSync(process.execPath, [checker, ...args], { encoding: "utf8" });

test("the candidate model is rejected when it loses a device from identical API data", t => {
  const directory = mkdtempSync(join(tmpdir(), "console-topology-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const write = (name, content) => {
    const file = join(directory, name);
    writeFileSync(file, content);
    return file;
  };
  const row = id => ({ info: { id, name: "shared name", machine: id, platform: "linux", subsystems: ["inventory"] } });
  const workspace = write("workspace.json", JSON.stringify({ controllers: { a: row("a"), b: row("b") } }));
  const source = readFileSync(model, "utf8");
  const previous = write("previous.mjs", source);
  const candidate = write("candidate.mjs", source.replace("records=records.map", "records=records.slice(0,1).map"));
  const baseline = run("measure", workspace, previous);
  const observed = run("measure", workspace, candidate);
  assert.equal(baseline.status, 0, baseline.stderr);
  assert.equal(observed.status, 0, observed.stderr);
  assert.equal(JSON.parse(baseline.stdout).accountDevices, JSON.parse(observed.stdout).accountDevices);
  const before = write("baseline.json", baseline.stdout);
  const after = write("observed.json", observed.stdout);
  assert.equal(run("compare", before, before).status, 0);
  const result = run("compare", before, after);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /machines decreased from 2 to 1/);
  assert.match(result.stderr, /nodeFunctions decreased from 2 to 1/);
});
