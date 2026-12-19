import test from "node:test";
import assert from "node:assert/strict";
import { parseRegistry, checkRegistry, decodeJwtExp, statusFor, validHost, morningReport, tirionHandoff } from "../src/expiry.js";
import { loadCheckpoint, saveCheckpoint, MODEL_CAP } from "../src/agent.js";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const NOW = Date.parse("2026-12-19T00:00:00Z");
const jwt = (payload) => {
  const b = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
  return `${b({ alg: "none" })}.${b(payload)}.fakesig`;
};

test("expired, critical, warn, ok thresholds", () => {
  assert.equal(statusFor(NOW - 1, NOW), "expired");
  assert.equal(statusFor(NOW + 3 * 86400000, NOW), "critical");
  assert.equal(statusFor(NOW + 20 * 86400000, NOW, 30), "warn");
  assert.equal(statusFor(NOW + 90 * 86400000, NOW, 30), "ok");
  assert.equal(statusFor(NaN, NOW), "unknown");
});

test("registry with secret value field refused", () => {
  assert.throws(() => parseRegistry(JSON.stringify({ entries: [{ name: "k", kind: "rotation", rotateBy: "2027-01-01", apiKey: "abc" }] })), /secret value field/);
  assert.throws(() => parseRegistry(JSON.stringify({ entries: [{ name: "k", kind: "rotation", rotateBy: "2027-01-01", note: "sk-1234567890abcdefghij" }] })), /shaped like a secret/);
  assert.throws(() => parseRegistry(JSON.stringify({ entries: [{ name: "k", kind: "jwt", exp: 1, note: jwt({ exp: 9999999999 }) }] })), /shaped like a secret/);
});

test("bad hosts refused, good hosts pass", () => {
  for (const h of ["", "localhost", "-bad.com", "a..b.com", "127.0.0.1", "exa mple.com", "example", "http://example.com"]) {
    assert.equal(validHost(h), false, h);
  }
  assert.equal(validHost("api.example.co.uk"), true);
  assert.throws(() => parseRegistry(JSON.stringify({ entries: [{ name: "x", kind: "tls", host: "bad host" }] })), /bad host/);
});

test("JWT malformed, no exp, clock skew, nbf after exp", () => {
  assert.throws(() => decodeJwtExp("not-a-jwt"), /malformed/);
  assert.throws(() => decodeJwtExp("a.b"), /malformed/);
  assert.throws(() => decodeJwtExp(jwt({ sub: "x" })), /no numeric exp/);
  const skew = decodeJwtExp(jwt({ exp: NOW / 1000 + 86400, iat: NOW / 1000 + 3600 }), { nowMs: NOW });
  assert.match(skew.warnings.join(" "), /clock skew/);
  const never = decodeJwtExp(jwt({ exp: NOW / 1000 + 10, nbf: NOW / 1000 + 100 }), { nowMs: NOW });
  assert.match(never.warnings.join(" "), /never be valid/);
  const ok = decodeJwtExp(jwt({ exp: NOW / 1000 + 86400 }), { nowMs: NOW });
  assert.equal(ok.verified, false);
});

test("checkRegistry sorts worst first with fake TLS", async () => {
  const reg = parseRegistry(JSON.stringify({ entries: [
    { name: "good", kind: "rotation", rotateBy: "2027-06-01" },
    { name: "dead", kind: "rotation", rotateBy: "2026-12-01" },
    { name: "site", kind: "tls", host: "example.com" },
    { name: "tok", kind: "jwt", exp: NOW / 1000 + 5 * 86400 },
  ] }));
  const report = await checkRegistry(reg, { nowMs: NOW, tlsChecker: async () => ({ expiresAtMs: NOW + 20 * 86400000, issuer: "Test CA", warnings: [] }) });
  assert.deepEqual(report.results.map((r) => r.name), ["dead", "tok", "site", "good"]);
  assert.deepEqual(report.counts, { expired: 1, critical: 1, warn: 1, unknown: 0, ok: 1 });
  assert.match(morningReport(report), /Act today: dead, tok/);
  assert.match(tirionHandoff(report), /Never write a secret value/);
});

test("TLS failure reads unknown, never ok", async () => {
  const reg = parseRegistry(JSON.stringify({ entries: [{ name: "site", kind: "tls", host: "example.com" }] }));
  const report = await checkRegistry(reg, { nowMs: NOW, tlsChecker: async () => ({ expiresAtMs: NaN, warnings: ["TLS check failed: ENOTFOUND"] }) });
  assert.equal(report.results[0].status, "unknown");
});

test("duplicate names and junk registries refused", () => {
  assert.throws(() => parseRegistry("nope"), /not valid JSON/);
  assert.throws(() => parseRegistry(JSON.stringify({ entries: [
    { name: "a", kind: "rotation", rotateBy: "2027-01-01" },
    { name: "a", kind: "rotation", rotateBy: "2027-01-01" },
  ] })), /Duplicate/);
});

test("checkpoint resume survives, model cap is 25", () => {
  const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "expiry-")), "checkpoint.json");
  saveCheckpoint({ cycle: 7, modelCalls: 3, startedAt: "x", history: [] }, file);
  const cp = loadCheckpoint(file);
  assert.equal(cp.cycle, 7);
  assert.equal(MODEL_CAP, 25);
  assert.equal(loadCheckpoint(path.join(os.tmpdir(), "missing-expiry-cp.json")).cycle, 0);
});
