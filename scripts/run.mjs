// Quantum Shield GitHub Action runner: scans the checked-out code on the runner (nothing is uploaded),
// writes a Markdown report + optional CBOM, posts a job summary and sets outputs.
import { spawnSync } from "node:child_process";
import { appendFileSync, existsSync, statSync, writeFileSync } from "node:fs";
import * as path from "node:path";

const env = process.env;
const cli = env.QS_CLI;
const workspace = env.GITHUB_WORKSPACE || process.cwd();
const SEVERITIES = ["critical", "high", "medium", "low", "info"];

function fail(msg) {
  console.log(`::error title=Quantum Shield::${String(msg).replace(/%/g, "%25").replace(/\r?\n/g, "%0A")}`);
  process.exit(1);
}

const target = path.resolve(workspace, env.QS_PATH || ".");
if (!target.startsWith(path.resolve(workspace))) fail(`path must be inside the workspace: ${env.QS_PATH}`);
if (!existsSync(target) || !statSync(target).isDirectory()) fail(`path not found or not a folder: ${env.QS_PATH}`);
const failOn = (env.QS_FAIL_ON || "high").toLowerCase();
if (failOn !== "none" && !SEVERITIES.includes(failOn)) fail(`fail-on must be one of ${SEVERITIES.join(", ")}, none`);
const shelf = env.QS_SHELF_LIFE || "10";
if (!/^\d{1,3}$/.test(shelf) || Number(shelf) > 100) fail("shelf-life must be a number of years (0-100)");
const policy = env.QS_POLICY || "nist";
if (!["nist", "cnsa2"].includes(policy)) fail("policy must be nist or cnsa2");

const runCli = (args) => spawnSync(process.execPath, [cli, ...args], { encoding: "utf8", maxBuffer: 256 * 1024 * 1024, env: { ...env, NO_COLOR: "1" } });

const reportPath = path.join(workspace, "quantum-shield-report.md");
const r = runCli(["scan", "code", target, "--json", "--no-save", "--shelf-life", shelf, "--policy", policy, "--out", reportPath]);
if (r.status !== 0 && r.status !== 1) fail(`scan failed: ${(r.stderr || "").trim().split("\n").slice(-3).join(" ")}`);
let report;
try {
  report = JSON.parse(r.stdout);
} catch {
  fail("could not read the scan result");
}

let cbomPath = "";
if ((env.QS_CBOM || "true").toLowerCase() !== "false") {
  cbomPath = path.join(workspace, "quantum-shield-cbom.cdx.json");
  const c = runCli(["cbom", target, "--out", cbomPath]);
  if (c.status !== 0) {
    console.log(`::warning title=Quantum Shield::CBOM generation failed: ${(c.stderr || "").trim()}`);
    cbomPath = "";
  }
}

let web = null;
const website = (env.QS_WEBSITE || "").trim();
if (website) {
  const w = runCli(["scan", "web", website, "--json", "--shelf-life", shelf, "--policy", policy]);
  try {
    web = JSON.parse(w.stdout);
  } catch {
    console.log(`::warning title=Quantum Shield::website scan failed: ${(w.stderr || "").trim().split("\n").pop()}`);
  }
}

const rel = (f) => path.relative(workspace, f) || f;
const real = report.findings.filter((f) => f.severity !== "info");
for (const f of real.slice(0, 50)) {
  const level = f.severity === "critical" || f.severity === "high" ? "error" : f.severity === "medium" ? "warning" : "notice";
  const file = f.location?.file ? path.relative(workspace, path.join(target, f.location.file)) : undefined;
  const esc = (v) => String(v).replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
  const prop = (v) => esc(v).replace(/:/g, "%3A").replace(/,/g, "%2C");
  const props = [file ? `file=${prop(file)}` : "", file && f.location.line ? `line=${f.location.line}` : "", `title=${prop(`Quantum Shield: ${f.title}`)}`].filter(Boolean).join(",");
  console.log(`::${level} ${props}::${esc(`${f.plain} Fix: ${f.recommendation}`.slice(0, 900))}`);
}

const s = report.summary.bySeverity;
const lines = [
  `## Quantum Shield: grade ${report.grade.grade} (${report.grade.score}/100)`,
  "",
  `${real.length} finding(s) in \`${rel(target)}\`: ${s.critical} critical, ${s.high} high, ${s.medium} medium, ${s.low} low. Policy ${report.policy}, data shelf-life ${report.profile.dataShelfLifeYears} years.`,
  "",
];
if (real.length) {
  lines.push("| Severity | Finding | Location |", "|---|---|---|");
  for (const f of real.slice(0, 30)) lines.push(`| ${f.severity} | ${f.title.replace(/\|/g, "/")} | ${f.location?.file ? `\`${rel(path.join(target, f.location.file))}${f.location.line ? `:${f.location.line}` : ""}\`` : ""} |`);
  if (real.length > 30) lines.push("", `…and ${real.length - 30} more in the full report.`);
  lines.push("");
}
if (web) lines.push(`**Website ${web.subject}:** grade ${web.grade.grade} (${web.grade.score}/100), post-quantum key exchange: ${web.pq ? web.pq.status.replace(/-/g, " ") + (web.pq.group ? ` (${web.pq.group})` : "") : "unknown"}.`, "");
lines.push(`Report: \`${rel(reportPath)}\`${cbomPath ? ` · CBOM: \`${rel(cbomPath)}\`` : ""} · [Quantum Shield](https://project486.org/shield) by PROJECT486. Your code was scanned on this runner and not uploaded.`);
if (env.GITHUB_STEP_SUMMARY) appendFileSync(env.GITHUB_STEP_SUMMARY, lines.join("\n") + "\n");
else console.log(lines.join("\n"));

const out = { grade: report.grade.grade, score: String(report.grade.score), findings: String(real.length), report: rel(reportPath), cbom: cbomPath ? rel(cbomPath) : "" };
if (env.GITHUB_OUTPUT) appendFileSync(env.GITHUB_OUTPUT, Object.entries(out).map(([k, v]) => `${k}=${v}`).join("\n") + "\n");
else writeFileSync(path.join(workspace, "quantum-shield-outputs.json"), JSON.stringify(out, null, 2));

if (failOn !== "none") {
  const limit = SEVERITIES.indexOf(failOn);
  const hit = real.filter((f) => SEVERITIES.indexOf(f.severity) <= limit);
  if (hit.length) fail(`${hit.length} finding(s) at or above "${failOn}". See the job summary and ${rel(reportPath)}.`);
}
console.log(`Quantum Shield: grade ${report.grade.grade} (${report.grade.score}/100), ${real.length} finding(s).`);
