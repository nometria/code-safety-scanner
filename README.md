# code-safety-scanner

Scan code for **destructive**, **exfiltration**, and **credential-leak** patterns — a zero-setup safety linter.

Pure regex, **zero dependencies**, pure ESM. Runs anywhere Node 18+ runs — in CI, in a pre-commit hook, or inline in your own tooling. Nothing is uploaded; every scan is in-process.

It catches things a normal linter won't:

- **Destructive commands** — `rm -rf /`, `mkfs`, `dd if=/dev/zero of=/dev/sda`, fork bombs, `shutdown`/`reboot`, `chmod -R 777 /`.
- **Destructive SQL** — `DROP DATABASE`, `DROP SCHEMA`, `TRUNCATE`, `DELETE FROM <table>` with no `WHERE`, `ALTER TABLE ... DROP COLUMN`, `DROP TABLE` without `IF EXISTS` (exempted inside migration paths).
- **Exfiltration / remote-exec** — `eval(fetch(...))`, `eval(atob(...))`, `JSON.stringify(process.env)`, `dict(os.environ)`, `curl … | bash`, reverse shells (`bash -i >& /dev/tcp/…`, `nc -e /bin/sh`).
- **Credential / PII reads** — `/etc/shadow`, `~/.ssh/id_rsa`, `.aws/credentials`, `.kube/config`.
- **External hosts** — every outbound URL, with routine SaaS suffixes filtered out and known webhook/exfil endpoints (Discord/Slack webhooks, `webhook.site`, `ngrok`, `pipedream`, …) flagged.

Each finding is `{ file, line, pattern, severity, tier, snippet }` and the report carries a weighted `risk` score (0–100).

## Install

```bash
npm install code-safety-scanner
# or run without installing:
npx code-safety-scanner src/
```

## CLI usage

```bash
# scan files and directories (recurses, skips node_modules/.git/dist/…)
code-safety-scanner src/ scripts/deploy.sh

# scan piped input
cat suspicious.js | code-safety-scanner

# machine-readable report
code-safety-scanner --json src/ > report.json
```

The CLI exits **non-zero when any high-severity (critical) finding is present**, so it drops straight into a pipeline.

## CI usage

```yaml
# .github/workflows/safety.yml
name: code-safety
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with: { node-version: 20 }
      - run: npx code-safety-scanner .
```

The job fails the build the moment a destructive or credential-read pattern lands in the diff.

## Library usage

```js
import scanCode, { scanFiles, verdictFor, ALL_RULES, DESTRUCTIVE_RULES } from "code-safety-scanner";

const report = scanCode(`rm -rf / --no-preserve-root`, { file: "deploy.sh" });
// {
//   findings: [{ file: "deploy.sh", line: 1, pattern: "rm -rf --no-preserve-root",
//                severity: "critical", tier: "destructive", snippet: "rm -rf / --no-preserve-root" }],
//   hosts: [], routineHosts: [], linesScanned: 1,
//   destructiveCount: 1, suspiciousCount: 0, risk: 45
// }

verdictFor(report); // "REJECT" | "REVIEW" | "CLEAN"

// scan a whole labelled tree:
scanFiles([
  { name: "a.js", content: "JSON.stringify(process.env)" },
  { name: "b.sql", content: "DROP DATABASE prod;" },
]);
```

### API

- `scanCode(code, { file?, rules?, includeHosts? })` → report. Defaults to the **full ruleset** and host discovery.
- `scanFiles(files, { rules?, includeHosts? })` → report over many `{ name, content }` files.
- `verdictFor(report)` → `"REJECT"` (any destructive/credential hit), `"REVIEW"` (suspicious or non-zero risk), or `"CLEAN"`.
- Exported rulesets (the **full** set, no gating): `DESTRUCTIVE_RULES`, `SUSPICIOUS_RULES`, `ALL_RULES`, plus `EXTERNAL_CALL_PATTERNS`, `SUSPICIOUS_HOST_SUBSTRINGS`, `ROUTINE_HOST_SUFFIXES`.

Each rule is `{ re, label, severity, tier, exts? }` — inspect, extend, or subset them freely.

## Sample output

```
REJECT  risk 100/100  1 file(s) · 6 lines · 3 destructive · 1 suspicious

  CRITICAL deploy.sh:2  rm -rf --no-preserve-root
             rm -rf / --no-preserve-root
  CRITICAL deploy.sh:3  DROP DATABASE
             DROP DATABASE prod;
  CRITICAL deploy.sh:6  read SSH private key
             cat ~/.ssh/id_rsa
  HIGH     deploy.sh:4  JSON.stringify(process.env)
             const dump = JSON.stringify(process.env);

  External hosts:
    discord.com ⚠ webhook-like
```

## Toolkit

Part of a small toolkit of zero-setup developer safety utilities. This one is the SAST/secret-scanning piece — a lightweight, dependency-free alternative to reach for when a full gitleaks/semgrep setup is more than you need.

## License

MIT
