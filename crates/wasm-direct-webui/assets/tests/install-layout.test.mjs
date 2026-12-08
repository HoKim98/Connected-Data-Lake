import assert from "node:assert/strict";
import test from "node:test";
import {readFile} from "node:fs/promises";

test("installation commands wrap without a horizontal scroller", async () => {
  const css = await readFile(new URL("../style.css", import.meta.url), "utf8");
  const command = css.match(/\.installation-command code\{([^}]*)\}/)?.[1] ?? "";
  const box = css.match(/\.installation-command\{min-width:0;([^}]*)\}/)?.[1] ?? "";
  assert.match(command, /white-space:pre-wrap/);
  assert.match(command, /overflow-wrap:anywhere/);
  assert.match(command, /word-break:break-word/);
  assert.doesNotMatch(command, /overflow-x:auto/);
  assert.match(box, /width:100%/);
  assert.doesNotMatch(box, /width:max-content/);
});
