import path from "node:path";
import process from "node:process";
import { readJson, parseArgs, exitWithUsage, riskyInterpreters, basename, writeFile, asMarkdownTable, nowIso } from "./common.mjs";

function flattenAllowlist(data) {
  const rows = [];
  for (const [agentId, config] of Object.entries(data.agents || {})) {
    for (const entry of config.allowlist || []) {
      rows.push({
        agentId,
        pattern: String(entry.pattern || ""),
        lastResolvedPath: String(entry.lastResolvedPath || ""),
        lastUsedCommand: String(entry.lastUsedCommand || "")
      });
    }
  }
  return rows;
}

function keyOf(row) {
  return `${row.agentId}::${row.pattern}`;
}

export function compare(beforeData, afterData) {
  const beforeRows = flattenAllowlist(beforeData);
  const afterRows = flattenAllowlist(afterData);
  const beforeMap = new Map(beforeRows.map((row) => [keyOf(row), row]));
  const afterMap = new Map(afterRows.map((row) => [keyOf(row), row]));

  const added = [];
  const removed = [];
  const changed = [];

  for (const [key, row] of afterMap) {
    if (!beforeMap.has(key)) {
      added.push(row);
      continue;
    }
    const previous = beforeMap.get(key);
    if (
      previous.lastResolvedPath !== row.lastResolvedPath ||
      previous.lastUsedCommand !== row.lastUsedCommand
    ) {
      changed.push({ before: previous, after: row });
    }
  }

  for (const [key, row] of beforeMap) {
    if (!afterMap.has(key)) {
      removed.push(row);
    }
  }

  return { added, removed, changed };
}

function score(row) {
  const target = basename(row.lastResolvedPath || row.pattern);
  if (riskyInterpreters.has(target)) return "critical";
  if (row.pattern.includes("/*") || row.pattern.includes("**")) return "medium";
  return "low";
}

function render(result, beforePath, afterPath) {
  const rows = [];
  for (const row of result.added) {
    rows.push({
      severity: score(row),
      code: "added",
      location: `${row.agentId} -> ${row.pattern}`,
      message: row.lastUsedCommand || row.lastResolvedPath || "new allowlist entry"
    });
  }
  for (const row of result.removed) {
    rows.push({
      severity: "low",
      code: "removed",
      location: `${row.agentId} -> ${row.pattern}`,
      message: row.lastUsedCommand || row.lastResolvedPath || "removed allowlist entry"
    });
  }
  for (const pair of result.changed) {
    rows.push({
      severity: score(pair.after),
      code: "changed",
      location: `${pair.after.agentId} -> ${pair.after.pattern}`,
      message: `before: ${pair.before.lastUsedCommand || pair.before.lastResolvedPath} | after: ${pair.after.lastUsedCommand || pair.after.lastResolvedPath}`
    });
  }

  return {
    markdown: [
      "# approval diff",
      "",
      `generated: ${nowIso()}`,
      `before: ${beforePath}`,
      `after: ${afterPath}`,
      "",
      "## changes",
      "",
      rows.length ? asMarkdownTable(rows) : "no changes."
    ].join("\n"),
    rows
  };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname);

if (isMain) {
  const args = parseArgs(process.argv);
  const beforePath = args.before;
  const afterPath = args.after;

  if (!beforePath || !afterPath) {
    exitWithUsage("usage: node scripts/diff-approvals.mjs --before before.json --after after.json [--out approval-diff.md]");
  }

  const result = compare(readJson(beforePath), readJson(afterPath));
  const { markdown, rows } = render(result, beforePath, afterPath);
  process.stdout.write(`${markdown}\n`);
  if (args.out) {
    writeFile(args.out, markdown);
  }

  const hasCritical = rows.some((r) => r.severity === "critical");
  if (hasCritical) {
    process.exit(2);
  }
}
