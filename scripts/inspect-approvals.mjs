import path from "node:path";
import process from "node:process";
import {
  readJson,
  writeFile,
  parseArgs,
  exitWithUsage,
  basename,
  riskyInterpreters,
  riskyWrappers,
  hasWideWildcard,
  isAbsoluteish,
  inferCommandFamily,
  asMarkdownTable,
  nowIso
} from "./common.mjs";

function push(findings, severity, code, location, message, extra = {}) {
  findings.push({ severity, code, location, message, ...extra });
}

function inspectDefaults(findings, defaults, location) {
  const security = defaults?.security ?? "";
  const ask = defaults?.ask ?? "";
  const askFallback = defaults?.askFallback ?? "";
  const autoAllowSkills = defaults?.autoAllowSkills ?? false;

  if (security === "full" && ask === "off") {
    push(
      findings,
      "critical",
      "defaults_yolo",
      location,
      "full plus off means host exec can run without prompts on this host unless a stricter layer still wins."
    );
  }

  if (askFallback === "full") {
    push(
      findings,
      "high",
      "askfallback_full",
      location,
      "if no approval ui is reachable, full fallback allows the command instead of blocking it."
    );
  }

  if (autoAllowSkills === true) {
    push(
      findings,
      "medium",
      "auto_allow_skills",
      location,
      "skill bins are implicitly trusted. keep this off for strict explicit review."
    );
  }

  if (!defaults || Object.keys(defaults).length === 0) {
    push(
      findings,
      "medium",
      "defaults_empty",
      location,
      "defaults block is empty. confirm you are not depending on hidden local state or stale ui assumptions."
    );
  }
}

function inspectAllowlistEntry(findings, agentId, entry, index) {
  const pattern = String(entry?.pattern ?? "");
  const resolved = String(entry?.lastResolvedPath ?? "");
  const lastUsedCommand = String(entry?.lastUsedCommand ?? "");
  const target = basename(resolved || pattern);
  const location = `agents.${agentId}.allowlist[${index}]`;

  if (!pattern) {
    push(findings, "high", "blank_pattern", location, "allowlist entry has no pattern.");
    return;
  }

  if (!isAbsoluteish(pattern)) {
    push(
      findings,
      "medium",
      "non_absolute_pattern",
      location,
      "pattern is not absolute or home-relative. basename-only patterns are easy to misunderstand."
    );
  }

  if (hasWideWildcard(pattern)) {
    push(
      findings,
      "medium",
      "wide_wildcard",
      location,
      "pattern is broad. widen only when you can explain the whole blast radius."
    );
  }

  if (riskyInterpreters.has(target)) {
    push(
      findings,
      "critical",
      "interpreter_allowlisted",
      location,
      `interpreter or shell ${target} is allowlisted. this can collapse approval intent if arguments change.`
    );
  }

  if (riskyWrappers.has(target)) {
    push(
      findings,
      "high",
      "wrapper_allowlisted",
      location,
      `wrapper ${target} is allowlisted. confirm inner executable persistence is working the way you think.`
    );
  }

  // check inline eval first so we can suppress the weaker shell-syntax finding
  const isInlineEval = lastUsedCommand &&
    /(python|python3|node|ruby|perl|php|lua|osascript|pwsh|powershell)\s+(-c|--eval|-e|-p|-E|-r)\b/i.test(lastUsedCommand);

  if (isInlineEval) {
    push(
      findings,
      "critical",
      "inline_eval_seen",
      location,
      "last used command shows inline eval. keep strict inline eval on and avoid durable trust here."
    );
  }

  // only flag shell syntax when inline eval did not already fire
  // python parens like print(1) are not shell metacharacters
  const family = inferCommandFamily(lastUsedCommand);
  if (family === "shell" && !isInlineEval) {
    push(
      findings,
      "high",
      "shell_wrapped_command",
      location,
      "last used command includes shell control syntax. confirm this entry is not accidentally trusting a shell wrapper."
    );
  }

  if (pattern.includes("/bin/sh") || pattern.includes("/bin/bash") || pattern.includes("/bin/zsh")) {
    push(
      findings,
      "critical",
      "shell_binary_path",
      location,
      "shell binary path is allowlisted. one prompt can become a silent blanket trust grant."
    );
  }
}

function buildSummary(findings) {
  const counts = findings.reduce((acc, item) => {
    acc[item.severity] = (acc[item.severity] || 0) + 1;
    return acc;
  }, {});
  return {
    critical: counts.critical || 0,
    high: counts.high || 0,
    medium: counts.medium || 0,
    low: counts.low || 0,
    total: findings.length
  };
}

function toMarkdown(report) {
  const { inputPath, generatedAt, summary, findings } = report;
  const intro = [
    "# approval firewall report",
    "",
    `generated: ${generatedAt}`,
    `source: ${inputPath}`,
    "",
    "## summary",
    "",
    `- critical: ${summary.critical}`,
    `- high: ${summary.high}`,
    `- medium: ${summary.medium}`,
    `- low: ${summary.low}`,
    `- total: ${summary.total}`,
    "",
    "## findings",
    "",
    findings.length ? asMarkdownTable(findings) : "no findings."
  ];
  return intro.join("\n");
}

export function inspectApprovals(data) {
  const findings = [];
  inspectDefaults(findings, data.defaults || {}, "defaults");

  for (const [agentId, config] of Object.entries(data.agents || {})) {
    inspectDefaults(findings, config, `agents.${agentId}`);
    const allowlist = Array.isArray(config.allowlist) ? config.allowlist : [];
    allowlist.forEach((entry, index) => inspectAllowlistEntry(findings, agentId, entry, index));
  }

  const summary = buildSummary(findings);
  return { summary, findings };
}


const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname);

if (isMain) {
  const args = parseArgs(process.argv);
  const inputPath = args.input || args._[0];
  if (!inputPath) {
    exitWithUsage("usage: node scripts/inspect-approvals.mjs --input ~/.openclaw/exec-approvals.json [--out approval-report.md] [--json]");
  }

  const data = readJson(inputPath);
  const { summary, findings } = inspectApprovals(data);
  const report = {
    inputPath: path.resolve(inputPath),
    generatedAt: nowIso(),
    summary,
    findings
  };

  if (args.json) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    const markdown = toMarkdown(report);
    process.stdout.write(`${markdown}\n`);
    if (args.out) {
      writeFile(args.out, markdown);
    }
  }

  if (summary.critical > 0) {
    process.exit(2);
  }
}
