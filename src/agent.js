// Night shift runner. Sparse cycles, checkpoint resume, hard model cap.
// Deterministic checks are the product. A model, if a key exists, only
// summarises the morning report. No key means the shift still runs.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseRegistry, checkRegistry, morningReport, rotationRunbook, tirionHandoff } from "./expiry.js";

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const runsDir = path.join(root, "runs");
export const MODEL_CAP = 25;

export function loadCheckpoint(file = path.join(runsDir, "checkpoint.json")) {
  try { return JSON.parse(fs.readFileSync(file, "utf8")); }
  catch { return { cycle: 0, modelCalls: 0, startedAt: new Date().toISOString(), history: [] }; }
}

export function saveCheckpoint(cp, file = path.join(runsDir, "checkpoint.json")) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(cp, null, 2));
  fs.renameSync(tmp, file); // atomic, a kill mid write cannot corrupt resume
}

export function logLine(entry, file = path.join(runsDir, "log.jsonl")) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.appendFileSync(file, JSON.stringify({ at: new Date().toISOString(), ...entry }) + "\n");
}

// Optional Omega governed harness. Real packages, no key needed for the
// governed command path. Failure here never stops the deterministic shift.
export async function omegaProbe() {
  try {
    const { defineHarness } = await import("@future-agi/omega-sdk");
    const { FileMemoryStore } = await import("@future-agi/omega-memory");
    const store = new FileMemoryStore(path.join(runsDir, "omega-memory.json"));
    await store.put({ scope: "org", orgId: "expiry", content: "Expiry shift probe: deterministic checks ran.", tags: ["expiry"], importance: 0.5 });
    const harness = await defineHarness({ name: "expiry-night-shift", rootDir: path.join(runsDir, ".omega"), sandbox: "local" }).start();
    try {
      const result = await harness.runGovernedCommand({ command: process.execPath, args: ["-e", "process.exit(0)"], label: "expiry-probe" });
      return { ok: result.receipt.status === "passed", receipt: result.receipt.status, memory: "FileMemoryStore put ok" };
    } finally { await harness.stop(); }
  } catch (err) {
    return { ok: false, error: String(err?.message || err).slice(0, 300) };
  }
}

export async function runCycle({ registryFile = path.join(root, "registry.example.json"), nowMs = Date.now(), tlsChecker } = {}) {
  const cp = loadCheckpoint();
  const registry = parseRegistry(fs.readFileSync(registryFile, "utf8"));
  const report = await checkRegistry(registry, { nowMs, tlsChecker });
  cp.cycle += 1;
  // Model budget: reserved, capped, and unused without a key. The cap is
  // enforced here so a 429 or a runaway loop cannot eat the night.
  const hasKey = Boolean(process.env.GOOGLE_API_KEY || process.env.GROQ_API_KEY || process.env.OPENROUTER_API_KEY);
  const modelNote = hasKey
    ? (cp.modelCalls < MODEL_CAP ? "key present, summary slot reserved under cap" : "model cap reached, deterministic only")
    : "no model key, deterministic only";
  cp.history.push({ cycle: cp.cycle, at: report.checkedAt, counts: report.counts, modelCalls: cp.modelCalls });
  if (cp.history.length > 200) cp.history = cp.history.slice(-200);
  saveCheckpoint(cp);
  logLine({ cycle: cp.cycle, counts: report.counts, modelCalls: cp.modelCalls, modelCap: MODEL_CAP, modelNote });
  fs.mkdirSync(runsDir, { recursive: true });
  fs.writeFileSync(path.join(runsDir, "morning-report.md"), morningReport(report));
  fs.writeFileSync(path.join(runsDir, "tirion-handoff.md"), tirionHandoff(report));
  for (const r of report.results.filter((x) => ["expired", "critical", "warn"].includes(x.status))) {
    fs.writeFileSync(path.join(runsDir, `runbook-${r.name.replace(/[^a-z0-9-]+/gi, "-")}.md`), rotationRunbook(r));
  }
  return { report, checkpoint: cp, modelNote };
}

export async function runShift({ cycles = 12, intervalMs = 30 * 60 * 1000, registryFile } = {}) {
  const probe = await omegaProbe();
  logLine({ event: "shift-start", omega: probe, cycles, intervalMs });
  const cp = loadCheckpoint();
  const startCycle = cp.cycle;
  for (let i = 0; i < cycles; i++) {
    const { report } = await runCycle({ registryFile });
    console.log(`cycle ${startCycle + i + 1}: ${JSON.stringify(report.counts)}`);
    if (i < cycles - 1 && intervalMs > 0) await new Promise((r) => setTimeout(r, intervalMs));
  }
  logLine({ event: "shift-end", cycles });
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const cycles = Number(process.env.EXPIRY_CYCLES || 12);
  const intervalMs = Number(process.env.EXPIRY_INTERVAL_MS ?? 30 * 60 * 1000);
  runShift({ cycles, intervalMs }).catch((err) => { console.error(err.message); process.exit(2); });
}
