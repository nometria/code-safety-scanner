#!/usr/bin/env node
// code-safety-scanner CLI
//   code-safety-scanner file.js path/to/dir ...   # scan files/dirs
//   cat file | code-safety-scanner                 # scan stdin
//   code-safety-scanner --json src/                # machine-readable output
// Exits non-zero when a high-severity (critical/destructive) finding is present,
// so it drops straight into CI.

import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { scanFiles, verdictFor } from "./index.js";

const SCAN_EXTS = new Set([
  "js", "jsx", "ts", "tsx", "mjs", "cjs", "py", "sh", "bash", "sql",
  "rb", "go", "rs", "php", "pl", "ps1", "yml", "yaml", "txt", "env",
]);
const SKIP_DIRS = new Set([".git", "node_modules", "dist", "build", ".next", "vendor", "__pycache__"]);
const MAX_BYTES = 2 * 1024 * 1024;

const COLOR = process.stdout.isTTY && !process.env.NO_COLOR;
const c = (code, s) => (COLOR ? `\x1b[${code}m${s}\x1b[0m` : s);
const dim = (s) => c("2", s);
const bold = (s) => c("1", s);
const SEV_COLOR = { critical: 31, high: 33, medium: 36 };

function usage() {
  process.stdout.write(
    `code-safety-scanner — scan code for destructive, exfiltration, and credential-leak patterns.

Usage:
  code-safety-scanner [options] <file|dir>...
  <stdin> | code-safety-scanner [options]

Options:
  --json        Emit a JSON report instead of pretty text.
  -h, --help    Show this help.

Exit code is non-zero when a high-severity (critical) finding is present.
`,
  );
}

function extOf(name) {
  const dot = name.lastIndexOf(".");
  return dot >= 0 ? name.slice(dot + 1).toLowerCase() : "";
}

function collect(target, root, out) {
  let st;
  try {
    st = statSync(target);
  } catch {
    process.stderr.write(`code-safety-scanner: cannot access ${target}\n`);
    return;
  }
  if (st.isDirectory()) {
    for (const entry of readdirSync(target)) {
      if (SKIP_DIRS.has(entry)) continue;
      collect(join(target, entry), root, out);
    }
    return;
  }
  if (st.size > MAX_BYTES) return;
  const ext = extOf(target);
  if (ext && !SCAN_EXTS.has(ext)) return;
  try {
    const content = readFileSync(target, "utf8");
    const name = relative(root, target) || target;
    out.push({ name, ext, content });
  } catch {
    /* skip unreadable */
  }
}

async function readStdin() {
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  return Buffer.concat(chunks).toString("utf8");
}

function printPretty(report) {
  const verdict = verdictFor(report);
  const vColor = verdict === "REJECT" ? 31 : verdict === "REVIEW" ? 33 : 32;
  process.stdout.write(
    `\n${bold(c(vColor, verdict))}  ` +
      `risk ${bold(String(report.risk))}/100  ` +
      dim(`${report.filesScanned} file(s) · ${report.linesScanned} lines · `) +
      `${report.destructiveCount} destructive · ${report.suspiciousCount} suspicious\n\n`,
  );

  if (report.findings.length === 0) {
    process.stdout.write(dim("  No matching patterns.\n\n"));
  } else {
    const order = { critical: 0, high: 1, medium: 2 };
    const sorted = [...report.findings].sort(
      (a, b) => order[a.severity] - order[b.severity] || a.file.localeCompare(b.file) || a.line - b.line,
    );
    for (const f of sorted) {
      const sev = c(SEV_COLOR[f.severity] || 0, f.severity.toUpperCase().padEnd(8));
      process.stdout.write(`  ${sev} ${bold(`${f.file}:${f.line}`)}  ${f.pattern}\n`);
      process.stdout.write(`  ${dim("         " + f.snippet)}\n`);
    }
    process.stdout.write("\n");
  }

  if (report.hosts.length) {
    process.stdout.write(bold("  External hosts:\n"));
    for (const h of report.hosts) {
      process.stdout.write(`    ${h.host}${h.webhook ? c(31, " ⚠ webhook-like") : ""}\n`);
    }
    process.stdout.write("\n");
  }
}

async function main() {
  const argv = process.argv.slice(2);
  if (argv.includes("-h") || argv.includes("--help")) {
    usage();
    process.exit(0);
  }
  const json = argv.includes("--json");
  const targets = argv.filter((a) => !a.startsWith("-"));

  const files = [];
  if (targets.length === 0) {
    if (process.stdin.isTTY) {
      usage();
      process.exit(2);
    }
    const content = await readStdin();
    files.push({ name: "stdin", ext: "", content });
  } else {
    const root = process.cwd();
    for (const t of targets) collect(t, root, files);
  }

  if (files.length === 0) {
    process.stderr.write("code-safety-scanner: no scannable files found.\n");
    process.exit(2);
  }

  const base = scanFiles(files); // full ruleset + host discovery by default
  const report = { ...base, filesScanned: files.length };

  if (json) {
    process.stdout.write(
      JSON.stringify(
        {
          generatedAt: new Date().toISOString(),
          verdict: verdictFor(report),
          riskScore: report.risk,
          summary: {
            filesScanned: report.filesScanned,
            linesScanned: report.linesScanned,
            destructive: report.destructiveCount,
            suspicious: report.suspiciousCount,
          },
          findings: report.findings,
          externalHosts: report.hosts,
          routineHosts: report.routineHosts,
        },
        null,
        2,
      ) + "\n",
    );
  } else {
    printPretty(report);
  }

  // Fail CI on any high-severity (critical) finding.
  const hasHigh = report.findings.some((f) => f.severity === "critical");
  process.exit(hasHigh ? 1 : 0);
}

main().catch((err) => {
  process.stderr.write(`code-safety-scanner: ${err && err.stack ? err.stack : err}\n`);
  process.exit(2);
});
