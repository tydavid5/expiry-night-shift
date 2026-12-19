// Expiry core. Deterministic, no model, no secret values.
// A registry names things that expire. It never holds the secret itself.
import tls from "node:tls";

export class ExpiryError extends Error {}

const SECRET_KEY = /(?:secret|token|password|passwd|api[_-]?key|private|credential|auth|bearer|session|cookie)/i;
const SECRET_VALUE = /(?:sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|-----BEGIN|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,})/;
const HOST = /^(?:(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63})$/i;
const DAY = 86400000;

export function assertNoSecrets(node, path = "registry") {
  if (Array.isArray(node)) { node.forEach((v, i) => assertNoSecrets(v, `${path}[${i}]`)); return; }
  if (node && typeof node === "object") {
    for (const [k, v] of Object.entries(node)) {
      // A field that names a secret is refused even if empty. Names and
      // rotation dates are fine, values are not. jwtLabel is a name.
      if (SECRET_KEY.test(k) && !/label|name|id$/i.test(k)) {
        throw new ExpiryError(`Refused: ${path}.${k} looks like a secret value field. Expiry tracks names and dates, never secret values.`);
      }
      assertNoSecrets(v, `${path}.${k}`);
    }
    return;
  }
  if (typeof node === "string" && SECRET_VALUE.test(node)) {
    throw new ExpiryError(`Refused: ${path} contains something shaped like a secret value. Remove it, keep only the name and the date.`);
  }
}

export function parseRegistry(text) {
  let data;
  try { data = JSON.parse(text); } catch { throw new ExpiryError("Registry is not valid JSON."); }
  assertNoSecrets(data);
  if (!data || !Array.isArray(data.entries)) throw new ExpiryError("Registry needs an entries array.");
  if (data.entries.length > 500) throw new ExpiryError("Registry capped at 500 entries. Split it.");
  const seen = new Set();
  for (const e of data.entries) {
    if (!e || typeof e.name !== "string" || !e.name.trim()) throw new ExpiryError("Every entry needs a name.");
    if (seen.has(e.name)) throw new ExpiryError(`Duplicate entry name: ${e.name}`);
    seen.add(e.name);
    if (!["tls", "jwt", "rotation", "domain"].includes(e.kind)) throw new ExpiryError(`${e.name}: kind must be tls, jwt, rotation or domain.`);
    if (e.kind === "tls" && !validHost(e.host)) throw new ExpiryError(`${e.name}: bad host ${JSON.stringify(e.host ?? null)}.`);
    if (e.kind === "domain" && !validHost(e.domain)) throw new ExpiryError(`${e.name}: bad domain ${JSON.stringify(e.domain ?? null)}.`);
    if (e.kind === "rotation" && !parseDate(e.rotateBy)) throw new ExpiryError(`${e.name}: rotateBy must be an ISO date.`);
    if (e.kind === "jwt" && e.exp !== undefined && !Number.isFinite(e.exp)) throw new ExpiryError(`${e.name}: exp must be epoch seconds.`);
    if (e.warnDays !== undefined && !(Number.isFinite(e.warnDays) && e.warnDays >= 0 && e.warnDays <= 3650)) {
      throw new ExpiryError(`${e.name}: warnDays must be 0 to 3650.`);
    }
  }
  return data;
}

export function validHost(host) {
  return typeof host === "string" && HOST.test(host) && !host.includes("..") && !/^\d+\.\d+\.\d+\.\d+$/.test(host);
}

function parseDate(v) {
  if (typeof v !== "string") return null;
  const t = Date.parse(v);
  return Number.isFinite(t) ? t : null;
}

export function statusFor(expiresAtMs, nowMs, warnDays = 30) {
  if (!Number.isFinite(expiresAtMs)) return "unknown";
  const left = expiresAtMs - nowMs;
  if (left <= 0) return "expired";
  if (left <= 7 * DAY) return "critical";
  if (left <= warnDays * DAY) return "warn";
  return "ok";
}

export function decodeJwtExp(token, { nowMs = Date.now(), skewSeconds = 300 } = {}) {
  if (typeof token !== "string" || token.length > 8192) throw new ExpiryError("JWT refused: not a string or too long.");
  const parts = token.trim().split(".");
  if (parts.length !== 3 || parts.some((p) => !/^[A-Za-z0-9_-]+$/.test(p))) {
    throw new ExpiryError("JWT refused: malformed, needs three base64url parts.");
  }
  let payload;
  try { payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8")); }
  catch { throw new ExpiryError("JWT refused: payload is not JSON."); }
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) throw new ExpiryError("JWT refused: payload is not an object.");
  if (!Number.isFinite(payload.exp)) throw new ExpiryError("JWT refused: no numeric exp claim. A token with no expiry is the risk, name it in the registry as rotation instead.");
  const warnings = [];
  const nowS = nowMs / 1000;
  if (Number.isFinite(payload.iat) && payload.iat > nowS + skewSeconds) {
    warnings.push(`iat is ${Math.round(payload.iat - nowS)}s in the future, beyond ${skewSeconds}s clock skew. Issuer clock or this clock is wrong.`);
  }
  if (Number.isFinite(payload.nbf) && payload.nbf > payload.exp) warnings.push("nbf is after exp. This token can never be valid.");
  if (payload.exp - nowS > 10 * 365 * 86400) warnings.push("exp is over 10 years out. Check the issuer meant that.");
  // Signature is never checked here and the token is never stored.
  return { expiresAtMs: payload.exp * 1000, warnings, verified: false };
}

export function checkTls(host, { port = 443, timeoutMs = 8000, nowMs = Date.now() } = {}) {
  if (!validHost(host)) return Promise.reject(new ExpiryError(`Bad host: ${JSON.stringify(host)}`));
  return new Promise((resolve) => {
    const socket = tls.connect({ host, port, servername: host, timeout: timeoutMs }, () => {
      const cert = socket.getPeerCertificate();
      socket.end();
      const expiresAtMs = Date.parse(cert.valid_to);
      const startsMs = Date.parse(cert.valid_from);
      const warnings = [];
      if (Number.isFinite(startsMs) && startsMs > nowMs + 300000) warnings.push("Certificate is not valid yet, start date is in the future beyond 5 minutes skew.");
      if (cert.subjectaltname && !cert.subjectaltname.toLowerCase().includes(host.toLowerCase())) {
        warnings.push(`Certificate names do not obviously include ${host}: ${cert.subjectaltname.slice(0, 160)}`);
      }
      resolve({ expiresAtMs, issuer: cert.issuer?.O || cert.issuer?.CN || "unknown", warnings });
    });
    socket.on("timeout", () => { socket.destroy(); resolve({ expiresAtMs: Number.NaN, warnings: [`TLS check timed out after ${timeoutMs}ms.`] }); });
    socket.on("error", (err) => resolve({ expiresAtMs: Number.NaN, warnings: [`TLS check failed: ${err.code || err.message}`] }));
  });
}

export function parseRdapExpiration(rdapData) {
  if (!rdapData || typeof rdapData !== "object") return { expiresAtMs: Number.NaN, warnings: ["Invalid RDAP response: not an object."] };
  const events = rdapData.events;
  if (!Array.isArray(events)) return { expiresAtMs: Number.NaN, warnings: ["Invalid RDAP response: no events array."] };
  let expiresAtMs = Number.NaN;
  for (const ev of events) {
    if (ev && (ev.eventAction === "expiration" || ev.eventAction === "registry expiration")) {
      const t = parseDate(ev.eventDate);
      if (t !== null) {
        expiresAtMs = t;
        break;
      }
    }
  }
  if (!Number.isFinite(expiresAtMs)) {
    return { expiresAtMs: Number.NaN, warnings: ["RDAP response has no valid expiration event date."] };
  }
  const statusList = Array.isArray(rdapData.status) ? rdapData.status : [];
  const registrarObj = Array.isArray(rdapData.entities) ? rdapData.entities.find(e => Array.isArray(e.roles) && e.roles.includes("registrar")) : null;
  let registrar = "unknown";
  if (registrarObj && registrarObj.vcardArray && Array.isArray(registrarObj.vcardArray[1])) {
    for (const prop of registrarObj.vcardArray[1]) {
      if (prop[0] === "fn" && typeof prop[3] === "string") {
        registrar = prop[3];
        break;
      }
    }
  }
  return { expiresAtMs, registrar, statusList, warnings: [] };
}

export async function checkRdap(domain, { timeoutMs = 8000, fetcher = globalThis.fetch } = {}) {
  if (!validHost(domain)) return { expiresAtMs: Number.NaN, registrar: "unknown", statusList: [], warnings: [`Bad domain: ${JSON.stringify(domain)}`] };
  const url = `https://rdap.org/domain/${encodeURIComponent(domain)}`;
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    let res;
    try {
      res = await fetcher(url, { signal: controller.signal, headers: { accept: "application/json" } });
    } finally {
      clearTimeout(timer);
    }
    if (!res.ok) {
      return { expiresAtMs: Number.NaN, registrar: "unknown", statusList: [], warnings: [`RDAP fetch failed with HTTP status ${res.status}`] };
    }
    const json = await res.json();
    const parsed = parseRdapExpiration(json);
    return parsed;
  } catch (err) {
    return { expiresAtMs: Number.NaN, registrar: "unknown", statusList: [], warnings: [`RDAP fetch failed: ${err.message || err}`] };
  }
}

export async function checkEntry(entry, { nowMs = Date.now(), tlsChecker = checkTls, rdapChecker = checkRdap } = {}) {
  const base = { name: entry.name, kind: entry.kind, owner: entry.owner || "unowned", warnings: [] };
  let expiresAtMs = Number.NaN;
  if (entry.kind === "tls") {
    const r = await tlsChecker(entry.host, { nowMs });
    expiresAtMs = r.expiresAtMs; base.warnings.push(...(r.warnings || [])); base.issuer = r.issuer;
    base.detail = entry.host;
  } else if (entry.kind === "domain") {
    const r = await rdapChecker(entry.domain);
    expiresAtMs = r.expiresAtMs;
    base.warnings.push(...(r.warnings || []));
    base.registrar = r.registrar;
    base.domainStatus = r.statusList;
    base.detail = entry.domain;
  } else if (entry.kind === "rotation") {
    expiresAtMs = parseDate(entry.rotateBy); base.detail = `rotate by ${entry.rotateBy}`;
  } else if (entry.kind === "jwt") {
    // Registry holds exp only. A pasted token goes through decodeJwtExp
    // in the cheat test and is never written to disk.
    expiresAtMs = Number.isFinite(entry.exp) ? entry.exp * 1000 : Number.NaN;
    base.detail = entry.jwtLabel || "jwt";
    if (!Number.isFinite(expiresAtMs)) base.warnings.push("No exp recorded. Decode the token once and record only exp.");
  }
  const status = statusFor(expiresAtMs, nowMs, entry.warnDays ?? 30);
  const daysLeft = Number.isFinite(expiresAtMs) ? Math.floor((expiresAtMs - nowMs) / DAY) : null;
  return { ...base, status, daysLeft, expiresAt: Number.isFinite(expiresAtMs) ? new Date(expiresAtMs).toISOString() : null };
}

export async function checkRegistry(registry, opts = {}) {
  const results = [];
  for (const e of registry.entries) results.push(await checkEntry(e, opts));
  const order = { expired: 0, critical: 1, unknown: 2, warn: 3, ok: 4 };
  results.sort((a, b) => order[a.status] - order[b.status] || (a.daysLeft ?? 1e9) - (b.daysLeft ?? 1e9));
  const counts = { expired: 0, critical: 0, warn: 0, unknown: 0, ok: 0 };
  for (const r of results) counts[r.status]++;
  return { checkedAt: new Date(opts.nowMs ?? Date.now()).toISOString(), counts, results };
}

export function morningReport(report) {
  const lines = [`# Expiry morning report`, ``, `Checked ${report.checkedAt}. ${report.counts.expired} expired, ${report.counts.critical} critical, ${report.counts.warn} warning, ${report.counts.unknown} unknown, ${report.counts.ok} ok.`, ``];
  for (const r of report.results) {
    const when = r.daysLeft === null ? "date unknown" : r.daysLeft < 0 ? `${-r.daysLeft} days ago` : `${r.daysLeft} days left`;
    const extra = r.kind === "domain" && r.domainStatus && r.domainStatus.length ? ` [status: ${r.domainStatus.join(", ")} | registrar: ${r.registrar}]` : "";
    lines.push(`- ${r.status.toUpperCase()} ${r.name} (${r.kind}, ${r.detail}, owner ${r.owner}): ${when}${r.expiresAt ? `, expires ${r.expiresAt}` : ""}.${extra}`);
    for (const w of r.warnings) lines.push(`  - ${w}`);
  }
  const bad = report.results.filter((r) => ["expired", "critical"].includes(r.status));
  lines.push(``, bad.length ? `Act today: ${bad.map((r) => r.name).join(", ")}.` : `Nothing needs action today.`);
  return lines.join("\n") + "\n";
}

export function rotationRunbook(result) {
  return [
    `# Rotation runbook: ${result.name}`,
    ``,
    `Status ${result.status}, ${result.daysLeft === null ? "date unknown" : `${result.daysLeft} days left`}, owner ${result.owner}.`,
    ``,
    `1. Issue the replacement in the provider console. Do not paste the new secret into this repo, chat, or the registry.`,
    `2. Put the new value in the secret store the app already reads. Deploy or restart so it is picked up.`,
    `3. Verify live: run the check again and confirm the new date reads ok.`,
    `4. Revoke the old credential only after step 3 passes.`,
    `5. Update the registry date and owner. That date is the whole record.`,
    ``,
    `Tirion handoff: ask Tirion to draft the config patch that points the app at the new secret store key name. The patch names keys, never values. SonarQube gate must pass before merge.`,
    ``,
  ].join("\n");
}

export function tirionHandoff(report) {
  const bad = report.results.filter((r) => r.status !== "ok");
  return [
    `# Tirion handoff`,
    ``,
    `Expiry found ${bad.length} item(s) that are not ok at ${report.checkedAt}.`,
    `Draft a pull request that updates only registry dates, runbook files and config key names.`,
    `Never write a secret value into code, config, commits or this handoff.`,
    `Nothing merges until the SonarQube quality gate passes and a recheck reads ok.`,
    ``,
    ...bad.map((r) => `- ${r.name}: ${r.status}, ${r.daysLeft === null ? "date unknown" : `${r.daysLeft} days left`}, owner ${r.owner}`),
    ``,
  ].join("\n");
}
