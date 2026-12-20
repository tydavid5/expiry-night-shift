# Expiry

A certificate or token dies at 3am and nobody knew the date. Expiry is the night watch that knows every date, warns before it bites, and never holds a secret value.

Demo video: https://youtu.be/FAaktKKe3JY

Live dashboard: https://expiry-night-shift.vercel.app

## How it works

A registry file names the things that expire. Names, hosts, domains, owners and dates only. If a registry contains a field that looks like a secret value, or a string shaped like one, Expiry refuses the whole file loudly.

Four kinds of entry:

- `tls`: live TLS handshake to the host, reads the certificate end date, issuer and name coverage.
- `domain`: domain registration expiry check via RDAP (`https://rdap.org/domain/<domain>`), with days left and status using existing thresholds. Hostile input refused, network failure reads unknown, never ok.
- `jwt`: the recorded `exp` epoch seconds. Decode a token once with the cheat test, record only the date, throw the token away.
- `rotation`: the date a key must be rotated by, owned by a named human.

Status is expired, critical (7 days or less), warn (inside your warn window, 30 days by default), unknown, or ok. Unknown is never dressed up as ok. A failed check reads unknown with the reason.

## Run it

```sh
npm install
npm test
node src/cli.js check registry.example.json
node src/cli.js jwt <paste-a-token>
npm run demo
```

The overnight shift wakes every 30 minutes for 12 cycles, writes `runs/log.jsonl`, `runs/morning-report.md`, a rotation runbook per problem item, and `runs/tirion-handoff.md`. Kill it mid shift and restart: the checkpoint resumes at the next cycle, finished cycles are not repeated. That is the pull the plug test, and it is proven in the build log, cycle 1 killed, resume ran cycles 2 and 3.

```sh
npm run agent
```

## Omega and Tirion, honestly

Omega is real here. `@future-agi/omega-core`, `@future-agi/omega-sdk` and `@future-agi/omega-memory` 1.5.0 are installed. Each shift boots the Omega governed harness, runs a governed command, and writes to a FileMemoryStore. The probe receipt came back passed with no model key.

Deterministic checks do the work, so the shift runs with no key at all. A model is only a morning report summariser, hard capped at 25 calls per shift in code, so a rate limit cannot kill the log. Set one free key in `.env` when you want that summary. See `.env.example`. Keys are never committed.

Tirion 0.5.0.983 was installed with the official install script and verified. A headless run currently stops with `error: no provider is configured`. Until a provider key is stored with `tirion auth set`, this project was not built by Tirion and does not claim it was. The handoff file is ready for the moment a key exists: Tirion drafts the config patch that names keys, never values, and nothing merges until the SonarQube quality gate passes and a recheck reads ok.

## Judge cheat test, five minutes

1. Open the dashboard, paste a JWT that expired yesterday. It reads EXPIRED, signature not verified, token not stored.
2. Add a rotation date 5 days out. A red dial appears.
3. Put a secret shaped string in the registry and run the check. Refused, by name.
4. Add a domain whose certificate or registration expires soon to the registry and run `node src/cli.js check`. The live date comes back with days left.
5. Start `npm run agent`, kill it, start it again. The log continues from the next cycle.

## Honest limits

- JWT signatures are never verified. Expiry reads dates, it does not authenticate.
- TLS and RDAP checks need outbound connectivity. Behind a proxy or firewall failure reads unknown with the error, never ok.
- The dashboard watch is sample data, labelled as such. Browsers cannot read certificate dates, so live TLS and RDAP runs in the CLI and the agent.
- Rotation still needs a human in the provider console. Expiry drafts the runbook and the handoff, it does not touch your secrets, by design.
- The 6 hour run has not happened yet. Cycles, checkpoint and resume are proven at short intervals. The full night run starts once a model key exists, or runs deterministic only.
