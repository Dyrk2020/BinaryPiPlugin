/**
 * eval_extension — the MCP/submission harness of `eval/run_eval.py`.
 *
 * Jobs, nothing else:
 *
 *  1. Register the pi-ida MCP server with `exposure: "direct"`, so its tools are
 *     declared to the model like built-ins.  The server runs inside the task's
 *     temporary working directory (the runner launches pi there), which is where
 *     the copied `model` and `crash.casrep` live.
 *  2. Register two tools of our own: `submit_answer(kind, c1, t1, g1)` for the
 *     answer arms and `submit_harness(kind, code)` for the harness arms.  Each
 *     validates its payload, writes the answer file (`<cwd>/arm2.json` or
 *     `$PI_EVAL_ANSWER`) — plus `<cwd>/harness.c` for the harness — and returns
 *     `terminate: true` so the run ends on the submission instead of paying for
 *     a follow-up turn.
 *  3. When `PI_EVAL_GATE=1`, verify a submission by execution before accepting
 *     it: `submit_answer` writes the witness, runs `./model` and accepts only a
 *     SIGSEGV (exit status 139 / signal 11); `submit_harness` compiles the
 *     harness and runs it on the staged witness, same rule.  A miss returns the
 *     exit status and stderr as a tool error, so the model can retry instead of
 *     silently overwriting a correct `ida_solve` artifact with a wrong one.
 *  4. Append every `ida_solve` artifact it sees to `$PI_EVAL_TOOLWITNESS`, so the
 *     runner can record the last witness (and `sat`) for the gate in the
 *     answer's `meta`.
 *
 * The model is not allowed to call anything but the submission tool, the
 * `mcp__ida__*` tools, and (arm 2s7 only) the built-ins named in
 * `$PI_EVAL_ALLOW_TOOLS`: a `tool_call` gate blocks every other name, and the
 * runner additionally passes `--tools ...` and `--exclude-tools`.  Two
 * independent layers, because this is the arm whose independence from the
 * baseline is being measured.  `PI_EVAL_SUBMIT=0` registers no submission tool
 * at all (2s7 answers in its final message, like 1b7).
 */
import {
  type ExtensionAPI,
  withFileMutationQueue,
} from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import { Check, Errors } from "typebox/value";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { spawn } from "node:child_process";
import { basename, dirname, isAbsolute, resolve } from "node:path";
import { tmpdir } from "node:os";

/** Repository root: where `.venv` and `server/` live; overridable for a moved checkout. */
const ROOT =
  process.env.PI_IDA_ROOT ??
  "/home/bluish/Desktop/Purdue_Courses/BinaryPiPlugin";

/** IDA installation used by the pi-ida server (same defaults as `extensions/pi-ida.ts`). */
const IDADIR = "/opt/ida-pro-9.4";

/** Answer file; the runner passes an absolute path, the fallback is the sandbox cwd. */
const ANSWER_ENV = process.env.PI_EVAL_ANSWER ?? "arm2.json";

/** Harness source file written by `submit_harness`; the runner passes an absolute path. */
const HARNESS_ENV = process.env.PI_EVAL_HARNESS ?? "harness.c";

/** Target id the runner expects; empty when the extension is loaded by hand. */
const EXPECTED_TARGET = (process.env.PI_EVAL_TARGET ?? "").trim();

/** `1` when a submission must be verified by executing `./model` before it is accepted. */
const GATE_ENABLED = (process.env.PI_EVAL_GATE ?? "") === "1";

/** The executable a gated witness is run against, relative to the task cwd. */
const GATE_MODEL = process.env.PI_EVAL_MODEL ?? "./model";

/** Wall clock for one gated `./model` run (and for one harness compile/run). */
const GATE_TIMEOUT_MS = Number(process.env.PI_EVAL_GATE_TIMEOUT_MS ?? "20000");

/** Witness bytes for a gated harness run; staged by the runner outside the sandbox. */
const GATE_WITNESS_FILE = (process.env.PI_EVAL_GATE_WITNESS ?? "").trim();

/** Sidecar collecting every `ida_solve` artifact the server returned. */
const TOOL_WITNESS_ENV = (process.env.PI_EVAL_TOOLWITNESS ?? "").trim();

/** Built-ins the fail-closed tool gate lets through besides the MCP tools. */
const ALLOW_TOOLS = new Set(
  (process.env.PI_EVAL_ALLOW_TOOLS ?? "")
    .split(",")
    .map((name) => name.trim())
    .filter(Boolean),
);

/** `0` when the arm answers in its final message, so no submission tool is registered. */
const SUBMIT_ENABLED = process.env.PI_EVAL_SUBMIT !== "0";

/** Cap on the stdout/stderr text quoted back in a rejection diagnostic. */
const GATE_TEXT_CAP = 400;

const HEX_ADDR = "^0x[0-9a-fA-F]+$";
const ARG_NAME = "^arg[0-9]+$";
const HEX_BYTES = "^[0-9a-fA-F]*$";

/** The pinned per-arm answer, minus `meta` (the runner owns tokens/seconds/tool_calls). */
const answerSchema = Type.Object(
  {
    target: Type.String({ minLength: 1 }),
    c1: Type.Object(
      {
        ea: Type.String({ pattern: HEX_ADDR }),
        callers: Type.Array(Type.String({ pattern: HEX_ADDR })),
        is_call: Type.Boolean(),
      },
      { additionalProperties: false },
    ),
    t1: Type.Object(
      { sources: Type.Array(Type.String({ pattern: ARG_NAME })) },
      { additionalProperties: false },
    ),
    g1: Type.Object(
      { witness: Type.String({ pattern: HEX_BYTES }) },
      { additionalProperties: false },
    ),
  },
  { additionalProperties: false },
);

interface Answer {
  target: string;
  c1: { ea: string; callers: string[]; is_call: boolean };
  t1: { sources: string[] };
  g1: { witness: string };
}

const parameters = Type.Object(
  {
    kind: Type.String({
      minLength: 1,
      description:
        "Target id, exactly as given in the question (e.g. rot_add_s1).",
    }),
    c1: Type.Object(
      {
        ea: Type.String({
          pattern: HEX_ADDR,
          description:
            "Address of the faulting instruction, 0x-hex (use 0x0 if unknown).",
        }),
        callers: Type.Array(Type.String({ pattern: HEX_ADDR }), {
          description:
            "Addresses of the direct call instructions into the sink function.",
        }),
        is_call: Type.Boolean({
          description:
            "True when the sink function is reached by a direct call.",
        }),
      },
      { additionalProperties: false },
    ),
    t1: Type.Object(
      {
        sources: Type.Array(Type.String({ pattern: ARG_NAME }), {
          description:
            "argN parameters whose values reach the gate comparison.",
        }),
      },
      { additionalProperties: false },
    ),
    g1: Type.Object(
      {
        witness: Type.String({
          pattern: HEX_BYTES,
          description:
            "Input bytes, lowercase hex without 0x, that make the gate comparison true.",
        }),
      },
      { additionalProperties: false },
    ),
  },
  { additionalProperties: false },
);

type Params = {
  kind: string;
  c1: { ea: string; callers: string[]; is_call: boolean };
  t1: { sources: string[] };
  g1: { witness: string };
};

/** `submit_harness` payload: the target id and the complete C source. */
const harnessParameters = Type.Object(
  {
    kind: Type.String({
      minLength: 1,
      description:
        "Target id, exactly as given in the question (e.g. rot64_inline_s1).",
    }),
    code: Type.String({
      minLength: 1,
      description:
        "The complete contents of harness.c: a C file defining LLVMFuzzerTestOneInput. " +
        "Pass the source verbatim, without a markdown fence.",
    }),
  },
  { additionalProperties: false },
);

type HarnessParams = {
  kind: string;
  code: string;
};

/** Drop one wrapping markdown fence, in case the model added one anyway. */
function stripFence(text: string): string {
  const trimmed = text.replace(/\r\n/g, "\n").trim();
  const match = trimmed.match(/^```[A-Za-z0-9_+.-]*[ \t]*\n([\s\S]*?)\n?```$/);
  return match ? match[1] : text;
}

// ---------------------------------------------------------------------------
// execution gate
// ---------------------------------------------------------------------------
//: One finished child process: its exit status, terminating signal and output.
interface RunOutcome {
  code: number | null;
  signal: NodeJS.Signals | null;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  error: string | null;
}

/** Run one binary, capture (capped) stdout/stderr, and never throw. */
function runCaptured(
  argv: string[],
  cwd: string,
  stdinText: string | null,
  timeoutMs: number,
): Promise<RunOutcome> {
  const { promise, resolve: done } = Promise.withResolvers<RunOutcome>();
  const child = spawn(argv[0], argv.slice(1), {
    cwd,
    stdio: ["pipe", "pipe", "pipe"],
  });
  let stdout = "";
  let stderr = "";
  let timedOut = false;
  let spawnError: string | null = null;
  const timer = setTimeout(() => {
    timedOut = true;
    child.kill("SIGKILL");
  }, timeoutMs);
  child.stdout.on("data", (chunk: Buffer) => {
    if (stdout.length < 4096) stdout += chunk.toString("utf8");
  });
  child.stderr.on("data", (chunk: Buffer) => {
    if (stderr.length < 4096) stderr += chunk.toString("utf8");
  });
  child.on("error", (err: Error) => {
    spawnError = err.message;
  });
  child.on("close", (code, signal) => {
    clearTimeout(timer);
    done({ code, signal, stdout, stderr, timedOut, error: spawnError });
  });
  // The corpus binary may exit on argv[1] before reading stdin; writing to a
  // closed pipe must not abort the host process.
  child.stdin.on("error", () => {});
  child.stdin.end(stdinText ?? "");
  return promise;
}

/** The submitted bytes die exactly the way the gate store does. */
function gateTaken(outcome: RunOutcome): boolean {
  if (outcome.error !== null || outcome.timedOut) return false;
  // Spawned directly, so the signal is the child's own; a wrapper that reports
  // the shell convention (128 + SIGSEGV) is accepted as exit status 139.
  return outcome.signal === "SIGSEGV" || outcome.code === 139;
}

/** The libFuzzer build's UBSan handler turns the SIGSEGV into an abort (rc 1). */
function harnessFaulted(outcome: RunOutcome): boolean {
  if (gateTaken(outcome)) return true;
  if (outcome.error !== null || outcome.timedOut || outcome.code !== 1)
    return false;
  return /DEADLYSIGNAL|(?:Undefined|Address)BehaviorSanitizer: SEGV/.test(
    outcome.stderr,
  );
}

/** One short, quotable piece of child output for a rejection diagnostic. */
function quoted(text: string): string {
  const trimmed = text.trim();
  if (!trimmed) return "";
  const capped =
    trimmed.length > GATE_TEXT_CAP
      ? `${trimmed.slice(0, GATE_TEXT_CAP)}…`
      : trimmed;
  return JSON.stringify(capped);
}

/** What the model is told when a submitted witness does not kill the process. */
function gateDiagnostic(binary: string, outcome: RunOutcome): string {
  const status = outcome.error
    ? `could not be executed (${outcome.error})`
    : outcome.timedOut
      ? `timed out after ${GATE_TIMEOUT_MS} ms`
      : outcome.signal
        ? `died on ${outcome.signal}, not SIGSEGV`
        : `exited with code ${outcome.code}`;
  const parts = [`the gate was not taken: ${binary} ${status}`];
  if (!outcome.error && !outcome.timedOut && outcome.signal === null) {
    parts.push(
      `exit status ${outcome.code} is not 139 and no signal was raised`,
    );
  }
  const stderr = quoted(outcome.stderr);
  const stdout = quoted(outcome.stdout);
  if (stderr) parts.push(`stderr: ${stderr}`);
  if (stdout) parts.push(`stdout: ${stdout}`);
  return parts.join("; ");
}

/** Run `./model` on the witness the way `score.g1_detail` does. */
async function runWitnessGate(
  witnessHex: string,
  cwd: string,
): Promise<RunOutcome> {
  const dir = await mkdtemp(resolve(tmpdir(), "pi-gate-"));
  try {
    const witnessPath = resolve(dir, "witness.hex");
    await writeFile(witnessPath, witnessHex, "utf8");
    // Corpus binaries read the hex from argv[1] (and the older build from
    // stdin); both channels carry the same text, as in score._g1_execute.
    return await runCaptured(
      [resolve(cwd, GATE_MODEL), witnessPath],
      cwd,
      witnessHex,
      GATE_TIMEOUT_MS,
    );
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

/** Compile the submitted harness and require it to die on SIGSEGV. */
async function runHarnessGate(codePath: string, cwd: string): Promise<void> {
  if (!GATE_WITNESS_FILE) {
    throw new Error(
      "harness rejected: the execution gate is enabled but no witness was staged for the run",
    );
  }
  const exe = resolve(cwd, ".gate-harness");
  try {
    const compile = await runCaptured(
      ["clang", "-fsanitize=fuzzer", "-g", "-O1", "-o", exe, codePath, "-ldl"],
      cwd,
      null,
      GATE_TIMEOUT_MS * 4,
    );
    if (compile.error !== null || compile.code !== 0) {
      const detail = quoted(compile.stderr || compile.stdout);
      throw new Error(
        `harness rejected: compilation failed (${
          compile.error ?? `exit code ${compile.code}`
        })${detail ? `: ${detail}` : ""}`,
      );
    }
    const run = await runCaptured(
      [exe, "-runs=1", GATE_WITNESS_FILE],
      cwd,
      null,
      GATE_TIMEOUT_MS * 2,
    );
    if (!harnessFaulted(run)) {
      throw new Error(`harness rejected: ${gateDiagnostic("./harness", run)}`);
    }
  } finally {
    await rm(exe, { force: true });
  }
}

// ---------------------------------------------------------------------------
// ida_solve witness log (feeds `meta.tool_witness` and ACR)
// ---------------------------------------------------------------------------
interface SolveArtifact {
  ea: string | null;
  sat: boolean;
  witness: string;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function normaliseAddress(value: unknown): string | null {
  if (typeof value === "number" && Number.isFinite(value)) {
    return `0x${Math.trunc(value).toString(16)}`;
  }
  if (typeof value !== "string") return null;
  const text = value.trim().toLowerCase();
  const digits = text.startsWith("0x") ? text.slice(2) : text;
  if (!/^[0-9a-f]+$/.test(digits)) return null;
  return `0x${digits.replace(/^0+([0-9a-f])/, "$1")}`;
}

/** Find the `pi.solve/1` artifact inside an MCP result envelope. */
function solvePayload(value: unknown): Record<string, unknown> | null {
  const record = asRecord(value);
  if (!record) return null;
  for (const key of ["structuredContent", "result"]) {
    const nested = solvePayload(record[key]);
    if (nested) return nested;
  }
  if ("sat" in record || "witness" in record) return record;
  return null;
}

/** Dig the `ida_solve` artifact out of an MCP tool result. */
function solveArtifact(event: {
  content?: unknown;
  structuredContent?: unknown;
  input?: Record<string, unknown>;
}): SolveArtifact | null {
  const candidates: unknown[] = [];
  if (event.structuredContent !== undefined)
    candidates.push(event.structuredContent);
  for (const block of (event.content as
    | Array<Record<string, unknown>>
    | undefined) ?? []) {
    if (block && block.type === "text" && typeof block.text === "string") {
      try {
        candidates.push(JSON.parse(block.text));
      } catch {
        // Not JSON: the artifact is not in this block.
      }
    }
  }
  for (const candidate of candidates) {
    const payload = solvePayload(candidate);
    if (!payload) continue;
    const witness = payload.witness;
    return {
      ea: normaliseAddress(payload.gate_ea ?? event.input?.ea),
      sat: payload.sat === true,
      witness:
        typeof witness === "string"
          ? witness.trim().toLowerCase().replace(/^0x/, "")
          : "",
    };
  }
  return null;
}

const solveRecords: SolveArtifact[] = [];

/** Append one artifact to the sidecar; never fail the run over telemetry. */
async function recordSolve(artifact: SolveArtifact): Promise<void> {
  solveRecords.push(artifact);
  if (!TOOL_WITNESS_ENV) return;
  try {
    await writeFile(
      TOOL_WITNESS_ENV,
      JSON.stringify({ solves: solveRecords }) + "\n",
      "utf8",
    );
  } catch {
    // best effort
  }
}

/** Cross-field rules for a submitted harness. */
function harnessError(params: HarnessParams): string | null {
  if (EXPECTED_TARGET && params.kind !== EXPECTED_TARGET) {
    return `kind ${JSON.stringify(params.kind)} is not the target under analysis (${EXPECTED_TARGET})`;
  }
  const code = stripFence(params.code);
  if (!code.trim()) {
    return "code is empty";
  }
  if (!code.includes("LLVMFuzzerTestOneInput")) {
    return "code must define LLVMFuzzerTestOneInput";
  }
  return null;
}

function violation(value: unknown): string {
  const errors = [...Errors(answerSchema, value)]
    .slice(0, 6)
    .map((error) => `${error.path || "/"}: ${error.message}`);
  return errors.join("; ") || "answer does not match the schema";
}

/** Cross-field rules TypeBox cannot express, all of which are cheap to get right. */
function semanticError(params: Params): string | null {
  if (EXPECTED_TARGET && params.kind !== EXPECTED_TARGET) {
    return `kind ${JSON.stringify(params.kind)} is not the target under analysis (${EXPECTED_TARGET})`;
  }
  if (params.g1.witness.length % 2 !== 0) {
    return "witness must contain a whole number of bytes (an even number of hex digits)";
  }
  if (new Set(params.t1.sources).size !== params.t1.sources.length) {
    return "t1.sources must not repeat a parameter";
  }
  return null;
}

export default function (pi: ExtensionAPI) {
  pi.registerMcpServer("ida", {
    command: `${ROOT}/.venv/bin/python`,
    args: ["-m", "pi_ida.server"],
    // The runner launches pi with the task's sandbox as cwd, so the server sees
    // `model` and `crash.casrep` by the same relative names the model does.
    cwd: process.cwd(),
    env: {
      IDADIR,
      PYTHONPATH: `${ROOT}/server:${IDADIR}/idalib/python`,
      PI_IDA_AUDIT: `${ROOT}/var/audit.jsonl`,
    },
    exposure: "direct",
    timeout: 600,
    description:
      "IDA Pro 9.4 static analysis: function parameter/harness specs, microcode taint closures, CASR crash normalization, z3 boundary constraints",
  });

  if (SUBMIT_ENABLED) {
    pi.registerTool({
      name: "submit_answer",
      label: "Submit Answer",
      description:
        "Submit the final answer for this target. Call this exactly once, as your last action: " +
        "it validates the answer, writes it to arm2.json and ends the run. " +
        "kind is the target id from the question; c1/c1.ea is the faulting instruction address; " +
        "c1.callers lists the direct call-site instruction addresses; t1.sources lists argN names; " +
        "g1.witness is the hex input that takes the gate.",
      parameters,
      executionMode: "sequential",

      async execute(_toolCallId, params: Params, _signal, _onUpdate, ctx) {
        const answer: Answer = {
          target: EXPECTED_TARGET || params.kind,
          c1: {
            ea: params.c1.ea,
            callers: params.c1.callers,
            is_call: params.c1.is_call,
          },
          t1: { sources: params.t1.sources },
          g1: { witness: params.g1.witness },
        };

        if (!Check(answerSchema, answer)) {
          throw new Error(`answer rejected: ${violation(answer)}`);
        }
        const semantic = semanticError(params);
        if (semantic) {
          throw new Error(`answer rejected: ${semantic}`);
        }

        const cwd = resolve(ctx.cwd);
        if (GATE_ENABLED) {
          const outcome = await runWitnessGate(params.g1.witness, cwd);
          if (!gateTaken(outcome)) {
            throw new Error(
              `answer rejected: ${gateDiagnostic(GATE_MODEL, outcome)}`,
            );
          }
        }
        const targetPath = isAbsolute(ANSWER_ENV)
          ? ANSWER_ENV
          : resolve(cwd, ANSWER_ENV);
        const body = JSON.stringify(answer, null, 2) + "\n";
        await withFileMutationQueue(targetPath, async () => {
          await mkdir(dirname(targetPath), { recursive: true });
          await writeFile(targetPath, body, "utf8");
        });

        return {
          content: [
            {
              type: "text",
              text: `answer for ${answer.target} accepted and written to ${targetPath}; run complete`,
            },
          ],
          details: {
            target: answer.target,
            path: targetPath,
            bytes: Buffer.byteLength(body),
          },
          terminate: true,
        };
      },
    });

    pi.registerTool({
      name: "submit_harness",
      label: "Submit Harness",
      description:
        "Submit the final libFuzzer harness for this target. Call this exactly once, as your " +
        "last action: it validates that the source defines LLVMFuzzerTestOneInput, writes " +
        "harness.c and ends the run. kind is the target id from the question; code is the " +
        "complete C source verbatim (no markdown fence).",
      parameters: harnessParameters,
      executionMode: "sequential",

      async execute(
        _toolCallId,
        params: HarnessParams,
        _signal,
        _onUpdate,
        ctx,
      ) {
        const semantic = harnessError(params);
        if (semantic) {
          throw new Error(`harness rejected: ${semantic}`);
        }
        const code = stripFence(params.code);
        const body = code.endsWith("\n") ? code : code + "\n";
        const target = EXPECTED_TARGET || params.kind;

        const cwd = resolve(ctx.cwd);
        const harnessPath = isAbsolute(HARNESS_ENV)
          ? HARNESS_ENV
          : resolve(cwd, HARNESS_ENV);
        const targetPath = isAbsolute(ANSWER_ENV)
          ? ANSWER_ENV
          : resolve(cwd, ANSWER_ENV);
        const answer = {
          target,
          h1: { code: basename(harnessPath), bytes: Buffer.byteLength(body) },
        };
        const answerBody = JSON.stringify(answer, null, 2) + "\n";

        await withFileMutationQueue(harnessPath, async () => {
          await mkdir(dirname(harnessPath), { recursive: true });
          await writeFile(harnessPath, body, "utf8");
        });
        if (GATE_ENABLED) {
          await runHarnessGate(harnessPath, cwd);
        }
        await withFileMutationQueue(targetPath, async () => {
          await mkdir(dirname(targetPath), { recursive: true });
          await writeFile(targetPath, answerBody, "utf8");
        });

        return {
          content: [
            {
              type: "text",
              text:
                `harness for ${target} accepted (${Buffer.byteLength(body)} bytes), ` +
                `written to ${harnessPath}; run complete`,
            },
          ],
          details: {
            target,
            path: harnessPath,
            answer: targetPath,
            bytes: Buffer.byteLength(body),
          },
          terminate: true,
        };
      },
    });
  }

  // Every `ida_solve` artifact the server returned, in call order, for the
  // runner's `meta.tool_witness` (and the ACR metric computed from it).
  pi.on("tool_result", async (event) => {
    if (event.toolName !== "mcp__ida__ida_solve") {
      return undefined;
    }
    const artifact = solveArtifact(event);
    if (artifact) {
      await recordSolve(artifact);
    }
    return undefined;
  });

  // Fail closed: only the submission tools, the pi-ida tools and (2s7) the
  // shell tools named in PI_EVAL_ALLOW_TOOLS may run, whatever the CLI tool
  // selection says.
  pi.on("tool_call", async (event) => {
    const submission =
      SUBMIT_ENABLED &&
      (event.toolName === "submit_answer" ||
        event.toolName === "submit_harness");
    if (
      submission ||
      event.toolName.startsWith("mcp__ida__") ||
      ALLOW_TOOLS.has(event.toolName)
    ) {
      return undefined;
    }
    const extra = ALLOW_TOOLS.size ? `, ${[...ALLOW_TOOLS].join("/")}` : "";
    return {
      block: true,
      reason: `${event.toolName} is not available in this evaluation; use the pi-ida tools${extra} and the submission tool only`,
    };
  });
}
