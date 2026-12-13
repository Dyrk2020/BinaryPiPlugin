/**
 * TraceLedger (`pi-ida`) — Pi Extension.
 *
 * 1. Registers the IDA 9.4 MCP server in `codemode` exposure so structured payloads
 *    flow directly into `structuredContent` without middle-truncation.
 * 2. Exposes `ida_emit_artifact`, which invokes the matching `ida_*` producer,
 *    validates the response against `schemas/<kind>.schema.json`, checks existing
 *    `.pi/artifacts/` records for binary/IDB/epoch staleness, and persists the JSON
 *    directly inside Pi's file-mutation queue without model retyping.
 */
import { type ExtensionAPI, withFileMutationQueue } from "@earendil-works/pi-coding-agent";
import { Type, type Static, type TSchema } from "typebox";
import { Check, Errors } from "typebox/value";
import { readdir, readFile, writeFile, mkdir } from "node:fs/promises";
import { existsSync, realpathSync } from "node:fs";
import { dirname, resolve, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { createHash } from "node:crypto";

const EXT_DIR = dirname(fileURLToPath(import.meta.url));
const ROOT = process.env.PI_IDA_ROOT ?? resolve(EXT_DIR, "..");
const IDADIR = process.env.IDADIR ?? "/opt/ida-pro-9.4";
const PYTHON_BIN = process.env.PI_IDA_PYTHON ?? `${ROOT}/.venv/bin/python`;

/** Model-facing summaries stay within this many UTF-8 bytes; the artifact itself is structured. */
const MAX_SUMMARY_BYTES = 500;
const MAX_ARTIFACT_BYTES = 64 * 1024;

const parameters = Type.Object({
  kind: Type.Union([
    Type.Literal("harness"),
    Type.Literal("taint"),
    Type.Literal("crash"),
    Type.Literal("constraints"),
    Type.Literal("solve"),
    Type.Literal("graph"),
    Type.Literal("struct"),
    Type.Literal("match"),
    Type.Literal("cmp"),
    Type.Literal("staleness"),
    Type.Literal("batch"),
    Type.Literal("mutation"),
  ]),
  ea: Type.Optional(
    Type.String({
      description:
        "Function/instruction/global address, e.g. 0x4011a0 (harness, constraints, solve, graph, struct)",
    }),
  ),
  sink_ea: Type.Optional(
    Type.String({ description: "Sink instruction address, e.g. 0x4012c4 (taint)" }),
  ),
  casrep: Type.Optional(
    Type.String({
      description: ".casrep path, relative to the server's working directory (crash)",
    }),
  ),
  graph_kind: Type.Optional(
    Type.Union(
      [
        Type.Literal("callers"),
        Type.Literal("reach"),
        Type.Literal("xrefs"),
        Type.Literal("depth"),
      ],
      { description: "Graph query verb when kind='graph' (default: callers)" },
    ),
  ),
  depth: Type.Optional(
    Type.Integer({ minimum: 0, description: "Hop/level depth for reach, depth, or struct" }),
  ),
  binary_a: Type.Optional(
    Type.String({ description: "First binary path when kind='match'" }),
  ),
  binary_b: Type.Optional(
    Type.String({ description: "Second binary path when kind='match'" }),
  ),
  cmp_log: Type.Optional(
    Type.String({ description: "Compare JSONL path when kind='cmp'" }),
  ),
  target_path: Type.Optional(
    Type.String({ description: "Artifact file or directory to inspect when kind='staleness'" }),
  ),
  batch_ops: Type.Optional(
    Type.Array(Type.Record(Type.String(), Type.Unknown()), {
      description: "Array of {op, args} items when kind='batch'",
    }),
  ),
  mutations: Type.Optional(
    Type.Array(Type.Record(Type.String(), Type.Unknown()), {
      description: "Array of {op, ea, ...} mutation specs when kind='mutation'",
    }),
  ),
  commit: Type.Optional(
    Type.Boolean({ description: "Commit validated IDB mutations when kind='mutation' (default: false)" }),
  ),
  mode: Type.Optional(
    Type.Union(
      [Type.Literal("shared_lib"), Type.Literal("pie_copy"), Type.Literal("exec_env")],
      { description: "Harness mode; omit to derive it from PIE" },
    ),
  ),
  max_len: Type.Optional(
    Type.Integer({ minimum: 1, description: "Maximum fuzz input length (harness)" }),
  ),
  path: Type.Optional(
    Type.String({
      description:
        "Output path relative to the project root; defaults to .pi/artifacts/<kind>/<digest>.json",
    }),
  ),
});

type Params = Static<typeof parameters>;
type Kind = Params["kind"];

interface Provenance {
  binary_sha256: string;
  ea?: string;
  ida_imagebase?: string;
  idb_sha256?: string;
  func_epoch?: string;
  [key: string]: unknown;
}

interface Artifact {
  schema: string;
  prov: Provenance;
  trust: string;
  [key: string]: unknown;
}

function isArtifact(value: unknown): value is Artifact {
  if (typeof value !== "object" || value === null) return false;
  if (!("schema" in value) || typeof value.schema !== "string") return false;
  const prov = "prov" in value ? value.prov : undefined;
  if (typeof prov !== "object" || prov === null) return false;
  if (!("binary_sha256" in prov) || typeof prov.binary_sha256 !== "string") return false;
  return "trust" in value && value.trust === "untrusted-target-data";
}

function stalenessReason(current: Provenance, prior: Provenance): string | null {
  if (current.binary_sha256 !== prior.binary_sha256) return "different_binary";
  if (
    current.ida_imagebase &&
    prior.ida_imagebase &&
    current.ida_imagebase !== prior.ida_imagebase
  ) {
    return "different_imagebase";
  }
  if (current.idb_sha256 && prior.idb_sha256 && current.idb_sha256 !== prior.idb_sha256) {
    return "different_idb";
  }
  if (
    current.ea &&
    prior.ea &&
    current.ea === prior.ea &&
    current.func_epoch &&
    prior.func_epoch &&
    current.func_epoch !== prior.func_epoch
  ) {
    return "stale_analysis_epoch";
  }
  return null;
}

async function countStaleSiblings(dir: string, current: Provenance): Promise<number> {
  try {
    const entries = await readdir(dir);
    let stale = 0;
    for (const name of entries) {
      if (!name.endsWith(".json")) continue;
      try {
        const raw = await readFile(resolve(dir, name), "utf8");
        const parsed: unknown = JSON.parse(raw);
        if (isArtifact(parsed) && stalenessReason(current, parsed.prov) !== null) {
          stale += 1;
        }
      } catch {
        // Ignore unreadable sibling files during non-blocking staleness scan
      }
    }
    return stale;
  } catch {
    return 0;
  }
}

function required(
  params: Params,
  name: "ea" | "sink_ea" | "casrep" | "binary_a" | "binary_b",
): string {
  const value = params[name];
  if (typeof value !== "string" || value.length === 0) {
    throw new Error(`${params.kind} requires ${name}`);
  }
  return value;
}

function resolveProducer(p: Params): { tool: string; args: Record<string, unknown> } {
  switch (p.kind) {
    case "harness":
      return {
        tool: "ida_harness_spec",
        args: {
          ea: required(p, "ea"),
          ...(p.mode === undefined ? {} : { mode: p.mode }),
          ...(p.max_len === undefined ? {} : { max_len: p.max_len }),
        },
      };
    case "taint":
      return {
        tool: "ida_taint_closures",
        args: { ea: p.sink_ea ?? required(p, "ea") },
      };
    case "crash":
      return {
        tool: "ida_crash_normalize",
        args: { casrep: required(p, "casrep") },
      };
    case "constraints":
      return {
        tool: "ida_constraint_set",
        args: { ea: required(p, "ea") },
      };
    case "solve":
      return {
        tool: "ida_solve",
        args: { ea: required(p, "ea") },
      };
    case "graph": {
      const gkind = p.graph_kind ?? "callers";
      const ea = required(p, "ea");
      if (gkind === "reach") {
        return { tool: "ida_reach", args: { ea, ...(p.depth === undefined ? {} : { depth: p.depth }) } };
      }
      if (gkind === "xrefs") {
        return { tool: "ida_xrefs", args: { ea } };
      }
      if (gkind === "depth") {
        return { tool: "ida_depth", args: { entry_ea: ea, d: p.depth ?? 1 } };
      }
      return { tool: "ida_callers", args: { ea } };
    }
    case "struct":
      return {
        tool: "ida_struct_layout",
        args: {
          ea: required(p, "ea"),
          ...(p.depth === undefined ? {} : { max_depth: p.depth }),
        },
      };
    case "match":
      return {
        tool: "ida_diff_match",
        args: { a: required(p, "binary_a"), b: required(p, "binary_b") },
      };
    case "cmp":
      return {
        tool: "ida_cmp_pairs",
        args: p.cmp_log ? { path: p.cmp_log } : {},
      };
    case "staleness":
      return {
        tool: "ida_check_staleness",
        args: p.target_path ? { path: p.target_path } : {},
      };
    case "batch":
      if (!Array.isArray(p.batch_ops) || p.batch_ops.length === 0) {
        throw new Error("batch requires non-empty batch_ops");
      }
      return {
        tool: "ida_batch",
        args: { ops: p.batch_ops },
      };
    case "mutation":
      if (!Array.isArray(p.mutations) || p.mutations.length === 0) {
        throw new Error("mutation requires non-empty mutations");
      }
      return {
        tool: "ida_transact_mutations",
        args: { mutations: p.mutations, commit: p.commit ?? false },
      };
  }
}

interface CallToolResultLike {
  content: unknown;
  structuredContent?: unknown;
  isError?: boolean;
}

function isCallToolResult(value: unknown): value is CallToolResultLike {
  if (typeof value !== "object" || value === null || !("content" in value)) return false;
  if ("isError" in value && typeof value.isError !== "boolean") return false;
  return true;
}

interface WriteResult {
  schema: string;
  kind: Kind;
  path: string;
  digest: string;
  bytes: number;
  stale_siblings: number;
}

function clip(text: string, max: number): string {
  if (Buffer.byteLength(text, "utf8") <= max) return text;
  let out = "";
  for (const char of text) {
    if (Buffer.byteLength(out + char, "utf8") > max - 3) break;
    out += char;
  }
  return `${out}…`;
}

function resultText(result: { content?: unknown }): string {
  const blocks = Array.isArray(result.content) ? result.content : [];
  const parts: string[] = [];
  for (const block of blocks) {
    if (typeof block !== "object" || block === null || !("text" in block)) continue;
    if (typeof block.text !== "string" || block.text === "") continue;
    parts.push(block.text);
  }
  const text = parts.join("\n").trim();
  return text === "" ? "(no output)" : clip(text, 400);
}

function violation(kind: Kind, errors: Iterable<unknown>): string {
  const shown: string[] = [];
  for (const error of errors) {
    if (shown.length === 3) break;
    if (typeof error !== "object" || error === null) continue;
    const at =
      "instancePath" in error && typeof error.instancePath === "string" ? error.instancePath : "";
    const message =
      "message" in error && typeof error.message === "string" ? error.message : "is invalid";
    shown.push(`${at || "/"} ${message}`);
  }
  return clip(`artifact rejected by schemas/${kind}.schema.json: ${shown.join("; ")}`, 400);
}

const schemas = new Map<Kind, TSchema>();

async function loadSchema(kind: Kind): Promise<TSchema> {
  const cached = schemas.get(kind);
  if (cached !== undefined) return cached;
  const text = await readFile(`${ROOT}/schemas/${kind}.schema.json`, "utf8");
  const schema = JSON.parse(text) as TSchema;
  schemas.set(kind, schema);
  return schema;
}

export default function (pi: ExtensionAPI) {
  pi.registerMcpServer("ida", {
    command: PYTHON_BIN,
    args: ["-m", "pi_ida.server"],
    cwd: ROOT,
    env: {
      IDADIR,
      PYTHONPATH: `${ROOT}/server:${IDADIR}/idalib/python`,
      PI_IDA_AUDIT: process.env.PI_IDA_AUDIT ?? `${ROOT}/var/audit.jsonl`,
    },
    exposure: "codemode",
    timeout: 600,
    description:
      "TraceLedger (pi-ida) IDA Pro 9.4 headless evidence server: call graphs, microcode taint, Z3 constraints, struct/diff recovery, runtime cmp operands, and staleness checks",
  });

  pi.registerTool({
    name: "ida_emit_artifact",
    label: "Emit TraceLedger Artifact",
    description:
      "Produce, validate, check staleness, and persist a pi-ida artifact (harness|taint|crash|constraints|solve|graph|struct|match|cmp|staleness|batch|mutation) without model JSON retyping.",
    parameters,
    outputSchema: Type.Object({
      schema: Type.String(),
      kind: Type.String(),
      path: Type.String(),
      digest: Type.String(),
      bytes: Type.Integer(),
      stale_siblings: Type.Integer(),
    }),

    async execute(_toolCallId, params: Params, signal, onUpdate, ctx) {
      const producer = resolveProducer(params);
      const tool = `mcp__ida__${producer.tool}`;

      onUpdate?.({
        content: [{ type: "text", text: `calling ${tool}` }],
        details: { kind: params.kind, tool },
      });

      const outcome = await ctx.executeTool(tool, producer.args, signal ? { signal } : undefined);
      const envelope = outcome.result.structuredContent;
      if (outcome.isError || !isCallToolResult(envelope)) {
        throw new Error(`${tool} failed: ${resultText(outcome.result)}`);
      }
      if (envelope.isError) {
        throw new Error(`${tool} failed: ${resultText(envelope)}`);
      }

      const parsed = envelope.structuredContent;
      if (!isArtifact(parsed)) {
        throw new Error(
          `${tool} returned no artifact: missing schema, prov.binary_sha256 or trust marker`,
        );
      }

      const expect = `pi.${params.kind}/1`;
      if (parsed.schema !== expect) {
        throw new Error(`artifact rejected: schema ${parsed.schema} != ${expect}`);
      }

      const schema = await loadSchema(params.kind);
      if (!Check(schema, parsed)) {
        throw new Error(violation(params.kind, Errors(schema, parsed)));
      }

      const body = JSON.stringify(parsed, null, 2);
      const bytes = Buffer.byteLength(body, "utf8");
      if (bytes > MAX_ARTIFACT_BYTES) {
        throw new Error(`artifact rejected: ${bytes}B exceeds ${MAX_ARTIFACT_BYTES}B cap`);
      }

      const digest = createHash("sha256").update(body).digest("hex").slice(0, 16);
      const root = realpathSync(resolve(ctx.cwd));
      const candidate = resolve(
        root,
        params.path ?? `.pi/artifacts/${params.kind}/${digest}.json`,
      );
      // Canonicalize symlinks via nearest existing ancestor so symlinks cannot escape root.
      let probe = candidate;
      while (!existsSync(probe) && probe !== dirname(probe)) {
        probe = dirname(probe);
      }
      const canonParent = realpathSync(probe);
      const target = resolve(canonParent, relative(probe, candidate));
      if (target !== root && !target.startsWith(root + "/")) {
        throw new Error(`artifact rejected: path escapes the project root: ${target}`);
      }

      const staleSiblings = await countStaleSiblings(dirname(target), parsed.prov);

      onUpdate?.({
        content: [{ type: "text", text: `writing ${target}` }],
        details: { kind: params.kind },
      });

      await withFileMutationQueue(target, async () => {
        await mkdir(dirname(target), { recursive: true });
        await writeFile(target, body, "utf8");
      });

      const staleNote = staleSiblings > 0 ? ` [warning: ${staleSiblings} stale sibling(s)]` : "";
      const summary = clip(
        `stored ${parsed.schema} (${bytes} B) at ${target} ` +
          `[${digest}] prov ${parsed.prov.binary_sha256.slice(0, 16)}… ea=${
            parsed.prov.ea ?? "-"
          }${staleNote}`,
        MAX_SUMMARY_BYTES,
      );

      return {
        content: [{ type: "text", text: summary }],
        details: { kind: params.kind, path: target, digest, stale_siblings: staleSiblings },
        structuredContent: {
          schema: parsed.schema,
          kind: params.kind,
          path: target,
          digest,
          bytes,
          stale_siblings: staleSiblings,
        } satisfies WriteResult,
      };
    },
  });
}
