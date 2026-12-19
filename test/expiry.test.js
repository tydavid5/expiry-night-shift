import test from "node:test";
import assert from "node:assert/strict";
import { parseRegistry, checkRegistry, decodeJwtExp, statusFor, validHost, morningReport, tirionHandoff, checkRdap, parseRdapExpiration } from "../src/expiry.js";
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
  assert.throws(() => parseRegistry(JSON.stringify({ entries: [{ name: "x", kind: "domain", domain: "bad domain" }] })), /bad domain/);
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

test("checkRegistry sorts worst first with fake TLS and domain", async () => {
  const reg = parseRegistry(JSON.stringify({ entries: [
    { name: "good", kind: "rotation", rotateBy: "2027-06-01" },
    { name: "dead", kind: "rotation", rotateBy: "2026-12-01" },
    { name: "site", kind: "tls", host: "example.com" },
    { name: "tok", kind: "jwt", exp: NOW / 1000 + 5 * 86400 },
    { name: "dom", kind: "domain", domain: "example.com" },
  ] }));
  const report = await checkRegistry(reg, {
    nowMs: NOW,
    tlsChecker: async () => ({ expiresAtMs: NOW + 20 * 86400000, issuer: "Test CA", warnings: [] }),
    rdapChecker: async () => ({ expiresAtMs: NOW + 40 * 86400000, registrar: "Test Registrar", statusList: ["active"], warnings: [] })
  });
  assert.deepEqual(report.results.map((r) => r.name), ["dead", "tok", "site", "dom", "good"]);
  assert.deepEqual(report.counts, { expired: 1, critical: 1, warn: 1, unknown: 0, ok: 2 });
  assert.match(morningReport(report), /Act today: dead/);
  assert.match(tirionHandoff(report), /Never write a secret value/);
});

test("TLS and RDAP failure reads unknown, never ok", async () => {
  const reg = parseRegistry(JSON.stringify({
    entries: [
      { name: "site", kind: "tls", host: "example.com" },
      { name: "dom", kind: "domain", domain: "example.com" }
    ]
  }));
  const report = await checkRegistry(reg, {
    nowMs: NOW,
    tlsChecker: async () => ({ expiresAtMs: NaN, warnings: ["TLS check failed: ENOTFOUND"] }),
    rdapChecker: async () => ({ expiresAtMs: NaN, registrar: "unknown", statusList: [], warnings: ["RDAP fetch failed: ENOTFOUND"] })
  });
  assert.equal(report.results[0].status, "unknown");
  assert.equal(report.results[1].status, "unknown");
});

test("RDAP parsing handles various formats and mocked fetch", async () => {
  const sampleRdap = {
    events: [
      { eventAction: "expiration", eventDate: "2027-10-15T00:00:00Z" }
    ],
    status: ["active", "clientTransferProhibited"],
    entities: [
      { roles: ["registrar"], vcardArray: ["vcard", [["fn", {}, "text", "Mock Registrar Inc"]]] }
    ]
  };
  const parsed = parseRdapExpiration(sampleRdap);
  assert.equal(parsed.expiresAtMs, Date.parse("2027-10-15T00:00:00Z"));
  assert.equal(parsed.registrar, "Mock Registrar Inc");
  assert.deepEqual(parsed.statusList, ["active", "clientTransferProhibited"]);

  const mockFetcher = async () => ({
    ok: true,
    json: async () => sampleRdap
  });
  const rdapRes = await checkRdap("example.com", { fetcher: mockFetcher });
  assert.equal(rdapRes.expiresAtMs, Date.parse("2027-10-15T00:00:00Z"));

  const errorFetcher = async () => ({
    ok: false,
    status: 404
  });
  const errRes = await checkRdap("example.com", { fetcher: errorFetcher });
  assert.equal(Number.isNaN(errRes.expiresAtMs), true);
  assert.match(errRes.warnings.join(), /HTTP status 404/);

  const thrownFetcher = async () => { throw new Error("network down"); };
  const thrownRes = await checkRdap("example.com", { fetcher: thrownFetcher });
  assert.equal(Number.isNaN(thrownRes.expiresAtMs), true);
  assert.match(thrownRes.warnings.join(), /network down/);
});

test("hostile input in domain refused", () => {
  assert.throws(() => parseRegistry(JSON.stringify({ entries: [{ name: "d", kind: "domain", domain: "not a domain!" }] })), /bad domain/);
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
