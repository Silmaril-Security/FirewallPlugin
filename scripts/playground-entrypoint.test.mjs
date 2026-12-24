import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtemp, rm, symlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

test("a linked checkout runs the launcher only as an entry point", async () => {
  const directory = await mkdtemp(join(tmpdir(), "playground-"));
  try {
    const link = join(directory, "linked checkout");
    await symlink(fileURLToPath(new URL("../", import.meta.url)), link, "junction");
    const script = join(link, "scripts/open-playground.mjs");
    const run = (...args) => execFileSync(process.execPath, args, { encoding: "utf8" });
    assert.match(run(script, "--help"), /Usage: node scripts\/open-playground/);
    assert.equal(run("--input-type=module", "-e", `import ${JSON.stringify(pathToFileURL(script).href)}`), "");
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
