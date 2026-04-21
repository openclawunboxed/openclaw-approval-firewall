import path from "node:path";
import process from "node:process";
import { readJson, parseArgs, exitWithUsage, writeFile, nowIso } from "./common.mjs";

export function generateAllowlistDoc(data) {
  const lines = [
    "# allowlist inventory",
    "",
    `generated: ${nowIso()}`,
    "",
    "## defaults",
    "",
    "```json",
    JSON.stringify(data.defaults || {}, null, 2),
    "```",
    ""
  ];

  for (const [agentId, config] of Object.entries(data.agents || {})) {
    lines.push(`## agent: ${agentId}`, "");
    lines.push("### policy", "", "```json", JSON.stringify({
      security: config.security,
      ask: config.ask,
      askFallback: config.askFallback,
      autoAllowSkills: config.autoAllowSkills
    }, null, 2), "```", "");
    lines.push("| pattern | resolved path | last used command |", "| --- | --- | --- |");
    for (const entry of config.allowlist || []) {
      lines.push(`| ${String(entry.pattern || "").replace(/\|/g, "\\|")} | ${String(entry.lastResolvedPath || "").replace(/\|/g, "\\|")} | ${String(entry.lastUsedCommand || "").replace(/\|/g, "\\|")} |`);
    }
    lines.push("");
  }

  return lines.join("\n");
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname);

if (isMain) {
  const args = parseArgs(process.argv);
  const inputPath = args.input || args._[0];
  if (!inputPath) {
    exitWithUsage("usage: node scripts/generate-allowlist-doc.mjs --input ~/.openclaw/exec-approvals.json [--out allowlist.md]");
  }

  const data = readJson(inputPath);
  const markdown = generateAllowlistDoc(data);
  process.stdout.write(`${markdown}\n`);
  if (args.out) {
    writeFile(args.out, markdown);
  }
}
