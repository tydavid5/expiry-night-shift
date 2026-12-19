import fs from "node:fs";
import { parseRegistry, checkRegistry, morningReport, decodeJwtExp, statusFor } from "./expiry.js";

const [cmd, arg] = process.argv.slice(2);
try {
  if (cmd === "check") {
    const registry = parseRegistry(fs.readFileSync(arg || "registry.example.json", "utf8"));
    const report = await checkRegistry(registry);
    console.log(morningReport(report));
    process.exit(report.counts.expired || report.counts.critical ? 2 : 0);
  } else if (cmd === "jwt") {
    // Cheat test path. Token is decoded in memory only, never stored.
    const r = decodeJwtExp(arg || "");
    console.log(`exp ${new Date(r.expiresAtMs).toISOString()} status ${statusFor(r.expiresAtMs, Date.now())} signature not verified`);
    for (const w of r.warnings) console.log(`warn: ${w}`);
  } else {
    console.log("Usage: node src/cli.js check registry.json | node src/cli.js jwt <token>");
    process.exit(2);
  }
} catch (err) { console.error(err.message); process.exit(2); }
