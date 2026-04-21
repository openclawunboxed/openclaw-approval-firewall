import process from "node:process";
import path from "node:path";
import { readFileSync } from "node:fs";
import { readJson, writeFile, parseArgs, exitWithUsage, riskyInterpreters, basename, asMarkdownTable } from "./common.mjs";

function parseJson5Like(filePath) {
  const raw = readFileSync(filePath, "utf8");
  const withoutComments = raw
    .replace(/\/\/.*$/gm, "")
    .replace(/\/\*[\s\S]*?\*\//g, "");
  const quotedKeys = withoutComments.replace(/([{,]\s*)([A-Za-z0-9_]+)\s*:/g, '$1"$2":');
  const withoutTrailingCommas = quotedKeys.replace(/,\s*([}\]])/g, "$1");
  return JSON.parse(withoutTrailingCommas);
}

function check(condition, severity, code, message, extra = {}) {
  return { ok: Boolean(condition), severity, code, message, ...extra };
}

export function inspectExecConfig(execConfig) {
  const checks = [];
  const exec = execConfig?.tools?.exec || {};
  checks.push(check(exec.security === "allowlist", "high", "exec_security_not_allowlist", "tools.exec.security should be allowlist for the firewall baseline."));
  checks.push(check(exec.ask === "on-miss", "medium", "exec_ask_not_on_miss", "tools.exec.ask should be on-miss for the firewall baseline."));
  checks.push(check(exec.strictInlineEval === true, "critical", "strict_inline_eval_off", "tools.exec.strictInlineEval should be true."));

  const safeBins = Array.isArray(exec.safeBins) ? exec.safeBins : [];
  const unsafeSafeBins = safeBins.filter((item) => riskyInterpreters.has(String(item).toLowerCase()));
  checks.push(check(unsafeSafeBins.length === 0, "critical", "unsafe_safe_bins", "safeBins should not include shells or interpreters.", { details: unsafeSafeBins.join(", ") }));

  const profiles = exec.safeBinProfiles || {};
  const jq = profiles.jq || {};
  checks.push(check(Array.isArray(jq.deniedFlags) && jq.deniedFlags.includes("-f") && jq.deniedFlags.includes("--from-file"), "medium", "jq_profile_weak", "jq safe-bin profile should block file-loading flags."));
  return checks;
}

export function inspectApprovalsConfig(approvals) {
  const checks = [];
  const defaults = approvals?.defaults || {};
  checks.push(check(defaults.security === "deny", "critical", "defaults_security_not_deny", "approval defaults security should be deny."));
  checks.push(check(defaults.ask === "on-miss", "high", "defaults_ask_not_on_miss", "approval defaults ask should be on-miss."));
  checks.push(check(defaults.askFallback === "deny", "critical", "defaults_fallback_not_deny", "approval defaults askFallback should be deny."));
  checks.push(check(defaults.autoAllowSkills !== true, "medium", "defaults_auto_allow_skills", "approval defaults autoAllowSkills should be false for strict review."));

  const agents = approvals?.agents || {};
  for (const [agentId, config] of Object.entries(agents)) {
    const prefix = `agents.${agentId}`;
    checks.push(check(config.security === "allowlist", "critical", `${prefix}_security_not_allowlist`, `${prefix} security should be allowlist.`));
    checks.push(check(config.ask === "on-miss", "high", `${prefix}_ask_not_on_miss`, `${prefix} ask should be on-miss.`));
    checks.push(check(config.askFallback === "deny", "critical", `${prefix}_fallback_not_deny`, `${prefix} askFallback should be deny.`));
    checks.push(check(config.autoAllowSkills !== true, "medium", `${prefix}_auto_allow_skills`, `${prefix} autoAllowSkills should be false for strict review.`));

    const allowlist = Array.isArray(config.allowlist) ? config.allowlist : [];
    const risky = allowlist.filter((entry) => riskyInterpreters.has(basename(entry?.pattern || entry?.lastResolvedPath || "")));
    checks.push(check(risky.length === 0, "critical", `${prefix}_allowlist_contains_interpreter`, `${prefix} allowlist should not contain shells or interpreters.`, {
      details: risky.map((entry) => entry.pattern || entry.lastResolvedPath).join(", ")
    }));

    const wide = allowlist.filter((entry) => String(entry?.pattern || "").includes("**") || String(entry?.pattern || "").endsWith("/*"));
    checks.push(check(wide.length === 0, "medium", `${prefix}_allowlist_contains_wildcards`, `${prefix} allowlist should stay narrow and reviewable.`, {
      details: wide.map((entry) => entry.pattern).join(", ")
    }));
  }

  return checks;
}

function toMarkdown(results, approvalsPath, execConfigPath) {
  const failed = results.filter((item) => !item.ok);
  const passed = results.filter((item) => item.ok);
  const rows = results.map((item) => ({
    severity: item.ok ? "pass" : item.severity,
    code: item.code,
    location: item.details || "baseline",
    message: item.message
  }));

  return [
    "# approval firewall verification",
    "",
    `approvals: ${approvalsPath}`,
    `exec config: ${execConfigPath}`,
    "",
    `pass: ${passed.length}`,
    `fail: ${failed.length}`,
    "",
    failed.length ? "## failed checks" : "## failed checks\n\nnone.",
    failed.length ? "" : "",
    failed.length ? asMarkdownTable(rows.filter((row) => row.severity !== "pass")) : "",
    "",
    "## all checks",
    "",
    asMarkdownTable(rows)
  ].filter(Boolean).join("\n");
}

export { parseJson5Like };

const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname);

if (isMain) {
  const args = parseArgs(process.argv);
  const approvalsPath = args.approvals;
  const execConfigPath = args["exec-config"];
  if (!approvalsPath || !execConfigPath) {
    exitWithUsage("usage: node scripts/verify-firewall-setup.mjs --approvals ~/.openclaw/exec-approvals.json --exec-config configs/openclaw.exec.strict.json5 [--out firewall-verification.md] [--json]");
  }

  const approvals = readJson(approvalsPath);
  const execConfig = parseJson5Like(execConfigPath);
  const results = [
    ...inspectApprovalsConfig(approvals),
    ...inspectExecConfig(execConfig)
  ];

  if (args.json) {
    process.stdout.write(`${JSON.stringify({ approvalsPath, execConfigPath, results }, null, 2)}\n`);
  } else {
    const markdown = toMarkdown(results, approvalsPath, execConfigPath);
    process.stdout.write(`${markdown}\n`);
    if (args.out) {
      writeFile(args.out, markdown);
    }
  }

  const hasCritical = results.some((r) => !r.ok && r.severity === "critical");
  if (hasCritical) {
    process.exit(2);
  }
}
