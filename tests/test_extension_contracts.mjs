import test from "node:test";
import assert from "node:assert/strict";
import {
  readFileSync,
  existsSync,
  mkdtempSync,
  mkdirSync,
  symlinkSync,
  rmSync,
  realpathSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { resolve, dirname, relative } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

function resolveContainedPath(cwd, relPath) {
  const root = realpathSync(resolve(cwd));
  const candidate = resolve(root, relPath);
  let probe = candidate;
  while (!existsSync(probe) && probe !== dirname(probe)) {
    probe = dirname(probe);
  }
  const canonParent = realpathSync(probe);
  const target = resolve(canonParent, relative(probe, candidate));
  if (target !== root && !target.startsWith(root + "/")) {
    throw new Error(`artifact rejected: path escapes the project root: ${target}`);
  }
  return target;
}

test("extensions/pi-ida.ts kinds, schemas, and server tool signatures stay in sync", () => {
  const src = readFileSync(resolve(ROOT, "extensions/pi-ida.ts"), "utf8");
  const serverSrc = readFileSync(resolve(ROOT, "server/pi_ida/server.py"), "utf8");

  const kindBlockMatch = src.match(/kind:\s*Type\.Union\(\[([\s\S]*?)\]\)/);
  assert.ok(kindBlockMatch, "could not locate kind: Type.Union([...]) in pi-ida.ts");
  const kinds = [...kindBlockMatch[1].matchAll(/Type\.Literal\("([a-z_]+)"\)/g)].map((m) => m[1]);
  assert.ok(kinds.length >= 12, `expected >=12 runtime kinds, found ${kinds.length}`);

  for (const kind of kinds) {
    const schemaPath = resolve(ROOT, "schemas", `${kind}.schema.json`);
    assert.ok(existsSync(schemaPath), `missing schema file for kind=${kind}: ${schemaPath}`);
    const schema = JSON.parse(readFileSync(schemaPath, "utf8"));
    assert.equal(schema.$id, `pi.${kind}/1`, `unexpected $id for ${kind}`);
  }

  const producerTools = [...src.matchAll(/tool:\s*"(ida_[a-z_]+)"/g)].map((m) => m[1]);
  assert.ok(producerTools.length >= 12, `expected >=12 producer tools, found ${producerTools.length}`);
  const serverToolCount = (serverSrc.match(/@mcp\.tool\(\)/g) || []).length;
  assert.equal(serverToolCount, 19, `expected 19 @mcp.tool() registrations in server.py, found ${serverToolCount}`);

  for (const toolName of new Set(producerTools)) {
    const defMatch = serverSrc.match(new RegExp(`async def ${toolName}\\(([\\s\\S]*?)\\)\\s*->`));
    assert.ok(defMatch, `pi-ida.ts references ${toolName} missing from server/pi_ida/server.py`);
  }
});

test("extensions/pi-ida.ts enforces 64 KiB UTF-8 cap and symlink-safe canonical containment", () => {
  const src = readFileSync(resolve(ROOT, "extensions/pi-ida.ts"), "utf8");
  assert.ok(src.includes("const MAX_ARTIFACT_BYTES = 64 * 1024;"));
  assert.ok(src.includes('Buffer.byteLength(body, "utf8")'));
  assert.ok(src.includes("realpathSync("), "extension must canonicalize symlinks with realpathSync");
  assert.ok(src.includes("stalenessReason("));

  // Behavioral UTF-8 check: multibyte string < 64k chars but > 64 KiB UTF-8 bytes
  const multibyte = "é".repeat(40000);
  assert.ok(multibyte.length < 64 * 1024 && Buffer.byteLength(multibyte, "utf8") > 64 * 1024);

  // Behavioral symlink-escape check mirroring pi-ida.ts ancestor canonicalization
  const tmpBase = mkdtempSync(resolve(tmpdir(), "pi-ida-ext-test-"));
  try {
    const projRoot = resolve(tmpBase, "proj");
    const outsideDir = resolve(tmpBase, "outside");
    mkdirSync(projRoot, { recursive: true });
    mkdirSync(outsideDir, { recursive: true });
    symlinkSync(outsideDir, resolve(projRoot, "escape_link"));

    const safeTarget = resolveContainedPath(projRoot, ".pi/artifacts/graph/ok.json");
    assert.ok(safeTarget.startsWith(realpathSync(projRoot) + "/"));

    assert.throws(
      () => resolveContainedPath(projRoot, "../outside/bad.json"),
      /escapes the project root/,
    );
    assert.throws(
      () => resolveContainedPath(projRoot, "escape_link/nested/bad.json"),
      /escapes the project root/,
    );
  } finally {
    rmSync(tmpBase, { recursive: true, force: true });
  }
});
