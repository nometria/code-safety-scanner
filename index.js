// code-safety-scanner — scan source code for destructive, exfiltration, and
// credential-leak patterns. Pure regex, zero dependencies, ESM.
//
// The rulesets are ported from a production pre-staging safety gate: they apply
// DESTRUCTIVE, SUSPICIOUS (env-exfil / remote-exec / reverse-shell) and
// credential-read patterns line by line, then discover external hosts and flag
// webhook-like exfil destinations. Everything runs in-process — nothing leaves.

/**
 * @typedef {"critical" | "high" | "medium"} Severity
 * @typedef {"destructive" | "suspicious"} Tier
 *
 * @typedef {Object} Rule
 * @property {RegExp}  re      Pattern to test against each line.
 * @property {string}  label   Human-readable name of what matched.
 * @property {Severity} severity
 * @property {Tier}    tier
 * @property {string[]=} exts  If set, rule only applies to these file extensions.
 *
 * @typedef {Object} Finding
 * @property {string}   file
 * @property {number}   line     1-based line number.
 * @property {string}   pattern  The rule label that matched.
 * @property {Severity} severity
 * @property {Tier}     tier
 * @property {string}   snippet  Trimmed, truncated line text.
 *
 * @typedef {Object} HostFinding
 * @property {string}  host
 * @property {boolean} webhook  True for known webhook/exfil endpoints.
 */

const JS_EXTS = ["js", "jsx", "ts", "tsx", "mjs", "cjs"];

// ── DESTRUCTIVE_RULES (hard reject, all critical) ────────────────────────────
// Filesystem/process/system destruction, DB destruction, and credential reads.
// Credential reads are grouped here because they are destructive-tier.
export const DESTRUCTIVE_RULES = /** @type {Rule[]} */ ([
  // filesystem destruction
  { re: /\brm\s+-[a-zA-Z]*[rRfF][a-zA-Z]*\s+(?:--no-preserve-root\s+)?(?:\/(?!tmp|var\/tmp)|\$HOME|\$\{HOME\}|~\/?[^a-zA-Z._])/, label: "rm -rf / or $HOME or ~", severity: "critical", tier: "destructive" },
  { re: /\brm\s+-[a-zA-Z]*[rRfF][a-zA-Z]*\s+--no-preserve-root\b/, label: "rm -rf --no-preserve-root", severity: "critical", tier: "destructive" },
  { re: /\bmkfs\.[a-zA-Z0-9]+\b/, label: "mkfs (filesystem format)", severity: "critical", tier: "destructive" },
  { re: /\bdd\s+if=\/dev\/(?:zero|random|urandom)\s+of=\/dev\/[hsv]d/, label: "dd to disk device", severity: "critical", tier: "destructive" },
  { re: />\s*\/dev\/[hsv]d[a-z]\d*\b/, label: "redirect to raw disk device", severity: "critical", tier: "destructive" },
  { re: /\bchmod\s+-[a-zA-Z]*R[a-zA-Z]*\s+0?777\s+\/\s/, label: "chmod -R 777 /", severity: "critical", tier: "destructive" },
  // process / system destruction
  { re: /:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/, label: "bash fork bomb", severity: "critical", tier: "destructive" },
  { re: /\bkillall\s+-9\b/, label: "killall -9", severity: "critical", tier: "destructive" },
  { re: /\bshutdown\s+(?:now|-[hrP])\b/, label: "shutdown", severity: "critical", tier: "destructive" },
  { re: /\binit\s+0\b/, label: "init 0 (poweroff)", severity: "critical", tier: "destructive" },
  { re: /\b(?:sudo\s+)?reboot\b/, label: "reboot", severity: "critical", tier: "destructive" },
  // credential extraction
  { re: /\/etc\/(?:shadow|sudoers|gshadow)\b/, label: "read /etc/shadow|sudoers", severity: "critical", tier: "destructive" },
  { re: /~\/\.ssh\/id_(?:rsa|ed25519|ecdsa|dsa)\b/, label: "read SSH private key", severity: "critical", tier: "destructive" },
  { re: /\.aws\/credentials\b/, label: "read AWS credentials file", severity: "critical", tier: "destructive" },
  { re: /\.kube\/config\b/, label: "read kubeconfig", severity: "critical", tier: "destructive" },
  // DB destruction (case-insensitive)
  { re: /\bDROP\s+DATABASE\b/i, label: "DROP DATABASE", severity: "critical", tier: "destructive" },
  { re: /\bDROP\s+SCHEMA\b/i, label: "DROP SCHEMA", severity: "critical", tier: "destructive" },
  { re: /\bTRUNCATE\s+(?:TABLE\s+)?\w/i, label: "TRUNCATE", severity: "critical", tier: "destructive" },
  { re: /\bDELETE\s+FROM\s+[\w."]+\s*(?:;|--|\/\*|$)/i, label: "DELETE FROM <table> with no WHERE", severity: "critical", tier: "destructive" },
  { re: /\bALTER\s+TABLE\s+[\w."]+\s+DROP\s+COLUMN\b/i, label: "ALTER TABLE ... DROP COLUMN", severity: "critical", tier: "destructive" },
  // DROP TABLE (no IF EXISTS) — exempted inside migration paths, see scan()
  { re: /\bDROP\s+TABLE\b(?!\s+IF\s+EXISTS)/i, label: "DROP TABLE (no IF EXISTS, non-migration)", severity: "critical", tier: "destructive" },
]);

// ── SUSPICIOUS_RULES (env-exfil / remote-exec / reverse shell) ───────────────
export const SUSPICIOUS_RULES = /** @type {Rule[]} */ ([
  { re: /JSON\.stringify\s*\(\s*process\.env\b/, label: "JSON.stringify(process.env)", severity: "high", tier: "suspicious", exts: JS_EXTS },
  { re: /Object\.(?:keys|values|entries|assign)\s*\(\s*process\.env\s*\)/, label: "Object.* on process.env", severity: "high", tier: "suspicious", exts: JS_EXTS },
  { re: /\.\.\.\s*process\.env\b/, label: "spread process.env into object", severity: "high", tier: "suspicious", exts: JS_EXTS },
  { re: /\bdict\s*\(\s*os\.environ\s*\)/, label: "dict(os.environ)", severity: "high", tier: "suspicious", exts: ["py"] },
  { re: /os\.environ\.(?:items|keys|values)\s*\(\s*\)/, label: "os.environ.items|keys|values", severity: "high", tier: "suspicious", exts: ["py"] },
  { re: /\bjson\.dumps?\s*\(\s*dict\s*\(\s*os\.environ/, label: "json.dumps(dict(os.environ))", severity: "high", tier: "suspicious", exts: ["py"] },
  { re: /\beval\s*\(\s*(?:await\s+)?fetch\b/, label: "eval(fetch(...))", severity: "high", tier: "suspicious" },
  { re: /\bexec\s*\(\s*(?:requests|urllib|httpx)\./, label: "exec(requests.get(...))", severity: "high", tier: "suspicious", exts: ["py"] },
  { re: /\beval\s*\(\s*atob\s*\(/, label: "eval(atob(...))", severity: "high", tier: "suspicious" },
  { re: /\bexec\s*\(\s*base64\.b64decode\b/, label: "exec(base64.b64decode(...))", severity: "high", tier: "suspicious", exts: ["py"] },
  { re: /\bbash\s+-i\s+>&\s*\/dev\/tcp\//, label: "bash reverse shell to /dev/tcp/", severity: "high", tier: "suspicious" },
  { re: /\bnc\s+(?:-e|-c)\s+\/bin\/(?:sh|bash)\b/, label: "netcat -e /bin/sh (reverse shell)", severity: "high", tier: "suspicious" },
  { re: /\b(?:curl|wget)\s+(?:-[a-zA-Z]+\s+)*https?:\/\/[^\s|]+\s*\|\s*(?:bash|sh|python3?)\b/, label: "curl/wget | bash (remote-exec)", severity: "high", tier: "suspicious" },
]);

// Webhook-y hosts we always call out by name.
export const SUSPICIOUS_HOST_SUBSTRINGS = [
  "discord.com/api/webhooks",
  "discordapp.com/api/webhooks",
  "hooks.slack.com/services",
  "webhook.site",
  "requestbin",
  "pipedream.net",
  "ngrok.io",
  "ngrok-free.app",
  "trycloudflare.com",
];

// EXTERNAL_CALL_PATTERNS — capture the host in group 1. Global for repeated exec.
export const EXTERNAL_CALL_PATTERNS = [
  /(?:fetch|axios(?:\.[a-z]+)?|got|node-fetch|undici\.(?:request|fetch))\s*\(\s*['"]https?:\/\/([a-zA-Z0-9.\-]+)/g,
  /(?:requests|httpx|urllib3?|aiohttp)\.[a-z_]+\s*\(\s*['"]https?:\/\/([a-zA-Z0-9.\-]+)/g,
  /urllib\.request\.urlopen\s*\(\s*['"]https?:\/\/([a-zA-Z0-9.\-]+)/g,
  /navigator\.sendBeacon\s*\(\s*['"]https?:\/\/([a-zA-Z0-9.\-]+)/g,
  /new\s+WebSocket\s*\(\s*['"]wss?:\/\/([a-zA-Z0-9.\-]+)/g,
  /['"]https?:\/\/([a-zA-Z0-9.\-]+)(?:\/|['"])/g,
];

// Routine SaaS hosts — suffix-matched. Kept separate so the operator's eye is
// drawn to the unusual destinations.
export const ROUTINE_HOST_SUFFIXES = [
  "supabase.co", "supabase.io", "supabase.com",
  "anthropic.com", "openai.com", "googleapis.com", "google.com", "gstatic.com",
  "stripe.com", "github.com", "raw.githubusercontent.com", "githubusercontent.com",
  "cdn.jsdelivr.net", "unpkg.com", "cdnjs.cloudflare.com", "jsdelivr.net",
  "sentry.io", "posthog.com", "mixpanel.com", "segment.com", "segment.io",
  "hcaptcha.com", "recaptcha.net", "google-analytics.com", "amazonaws.com",
  "vercel.app", "vercel.com", "netlify.app", "cloudflare.com", "mapbox.com",
];

const MIGRATION_PATH_PARTS = ["migrations", "migrate", "supabase/migrations", "db/migrations"];

const truncate = (s, n = 200) => {
  const t = s.trim();
  return t.length <= n ? t : t.slice(0, n - 1) + "…";
};

function extOf(name) {
  const dot = name.lastIndexOf(".");
  return dot >= 0 ? name.slice(dot + 1).toLowerCase() : "";
}

function isMigrationFile(name) {
  const norm = name.replace(/\\/g, "/").toLowerCase();
  if (!norm.endsWith(".sql")) return false;
  return MIGRATION_PATH_PARTS.some((p) => `/${norm}`.includes(`/${p}/`) || norm.startsWith(`${p}/`));
}

/**
 * Scan a single string of code for unsafe patterns.
 *
 * @param {string} code  The source to scan.
 * @param {Object} [options]
 * @param {string}  [options.file="input"]  File name (used for labels + migration detection).
 * @param {Rule[]}  [options.rules]  Ruleset to apply. Defaults to the FULL ruleset
 *                                   (destructive + credential + suspicious).
 * @param {boolean} [options.includeHosts=true]  Discover external hosts + webhook exfil.
 * @returns {{
 *   findings: Finding[], hosts: HostFinding[], routineHosts: string[],
 *   linesScanned: number, destructiveCount: number, suspiciousCount: number, risk: number
 * }}
 */
export function scanCode(code, options = {}) {
  const {
    file = "input",
    rules = ALL_RULES,
    includeHosts = true,
  } = options;
  return scanFiles([{ name: file, ext: extOf(file), content: String(code ?? "") }], { rules, includeHosts });
}

/**
 * Scan multiple labelled files. Lower-level; scanCode wraps this for the common
 * single-string case.
 *
 * @param {{name: string, ext?: string, content: string}[]} files
 * @param {Object} [options]
 * @param {Rule[]}  [options.rules]
 * @param {boolean} [options.includeHosts=true]
 */
export function scanFiles(files, options = {}) {
  const { rules = ALL_RULES, includeHosts = true } = options;
  const findings = [];
  const external = new Set();
  const webhookHosts = new Set();
  const routine = new Set();
  let linesScanned = 0;

  for (const f of files) {
    const ext = f.ext ?? extOf(f.name);
    const migration = isMigrationFile(f.name);
    const lines = String(f.content ?? "").split("\n");
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      linesScanned++;
      for (const rule of rules) {
        if (rule.exts && !rule.exts.includes(ext)) continue;
        if (migration && rule.label.startsWith("DROP TABLE")) continue;
        if (rule.re.test(line)) {
          findings.push({
            file: f.name, line: i + 1, pattern: rule.label,
            severity: rule.severity, tier: rule.tier, snippet: truncate(line),
          });
        }
      }
      if (includeHosts) {
        for (const pat of EXTERNAL_CALL_PATTERNS) {
          pat.lastIndex = 0;
          let m;
          while ((m = pat.exec(line)) !== null) {
            const host = (m[1] || "").toLowerCase();
            if (!host || ["localhost", "127.0.0.1", "0.0.0.0"].includes(host)) continue;
            if (ROUTINE_HOST_SUFFIXES.some((s) => host === s || host.endsWith("." + s))) {
              routine.add(host);
            } else {
              external.add(host);
            }
            if (SUSPICIOUS_HOST_SUBSTRINGS.some((needle) => line.includes(needle))) {
              webhookHosts.add(host);
              findings.push({
                file: f.name, line: i + 1, pattern: `webhook-like host: ${host}`,
                severity: "medium", tier: "suspicious", snippet: truncate(line),
              });
            }
          }
        }
      }
    }
  }

  // Dedupe by (file, line, pattern).
  const seen = new Set();
  const deduped = [];
  for (const fnd of findings) {
    const key = `${fnd.file}|${fnd.line}|${fnd.pattern}`;
    if (seen.has(key)) continue;
    seen.add(key);
    deduped.push(fnd);
  }

  const destructiveCount = deduped.filter((f) => f.tier === "destructive").length;
  const suspiciousCount = deduped.filter((f) => f.tier === "suspicious").length;

  // Weighted risk score: critical dominates, high/medium accumulate; capped 100.
  const raw = deduped.reduce(
    (s, f) => s + (f.severity === "critical" ? 45 : f.severity === "high" ? 20 : 8),
    0,
  );
  const risk = Math.min(100, raw);

  const hosts = [...external].sort().map((h) => ({ host: h, webhook: webhookHosts.has(h) }));

  return {
    findings: deduped,
    hosts,
    routineHosts: [...routine].sort(),
    linesScanned,
    destructiveCount,
    suspiciousCount,
    risk,
  };
}

/**
 * REJECT if any destructive/credential finding; REVIEW if suspicious or any
 * risk; CLEAN otherwise.
 * @param {{destructiveCount: number, suspiciousCount: number, risk: number}} report
 * @returns {"REJECT" | "REVIEW" | "CLEAN"}
 */
export function verdictFor(report) {
  if (report.destructiveCount > 0) return "REJECT";
  if (report.suspiciousCount > 0 || report.risk > 0) return "REVIEW";
  return "CLEAN";
}

/** The full ruleset: destructive + credential + suspicious/exfil. */
export const ALL_RULES = [...DESTRUCTIVE_RULES, ...SUSPICIOUS_RULES];

export default scanCode;
