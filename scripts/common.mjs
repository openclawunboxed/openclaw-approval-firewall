import fs from "node:fs";
import path from "node:path";
import process from "node:process";

export function readJson(filePath) {
  const raw = fs.readFileSync(filePath, "utf8");
  return JSON.parse(raw);
}

export function writeFile(filePath, content) {
  fs.writeFileSync(filePath, content, "utf8");
}

export function basename(p) {
  if (!p) return "";
  // handle both unix and windows path separators
  const name = p.split(/[/\\]/).filter(Boolean).pop() || "";
  const lower = name.toLowerCase();
  // strip .exe so windows binaries like pwsh.exe match riskyInterpreters
  return lower.endsWith(".exe") ? lower.slice(0, -4) : lower;
}

export function nowIso() {
  return new Date().toISOString();
}

export function parseArgs(argv) {
  const args = { _: [] };
  for (let i = 2; i < argv.length; i += 1) {
    const part = argv[i];
    if (part.startsWith("--")) {
      const key = part.slice(2);
      const next = argv[i + 1];
      if (next === undefined || next.startsWith("--")) {
        args[key] = true;
      } else {
        args[key] = next;
        i += 1;
      }
    } else {
      args._.push(part);
    }
  }
  return args;
}

export function exitWithUsage(message) {
  console.error(message);
  process.exit(1);
}

export const riskyInterpreters = new Set([
  "bash", "sh", "zsh", "fish",
  "python", "python3", "node", "ruby", "perl", "php", "lua",
  "osascript", "pwsh", "powershell", "cmd", "busybox", "toybox"
]);

export const riskyWrappers = new Set([
  "env", "nohup", "nice", "timeout", "stdbuf"
]);

export const readOnlyCommands = new Set([
  "cat", "grep", "rg", "ripgrep", "find", "fd", "ls", "tree",
  "wc", "cut", "head", "tail", "sort", "uniq", "jq", "sed", "awk",
  "git", "diff", "stat"
]);

export function normalizePathPattern(pattern) {
  return String(pattern || "").trim().toLowerCase();
}

export function hasWideWildcard(pattern) {
  const p = normalizePathPattern(pattern);
  return p.includes("**") || /[*?]\.[a-z0-9]+$/i.test(p) || p.endsWith("/*") || p === "*" || p === "**";
}

export function isAbsoluteish(pattern) {
  const p = String(pattern || "");
  return p.startsWith("/") || p.startsWith("~/") || /^[a-zA-Z]:[/\\]/.test(p);
}

// shell metacharacters excluding parens to avoid false positives
// on python/ruby/lua expressions inside command strings
const shellMetaRe = /[;&|`$<>]/;

// parens only count as shell syntax when combined with other shell
// control characters or when they appear outside obvious function
// call patterns like print(1) or len(x)
const shellParenRe = /\(\s*\)|\$\(|;\s*\(|&&\s*\(|\|\|\s*\(/;

export function inferCommandFamily(commandText) {
  const cmd = String(commandText || "").trim();
  if (!cmd) return "unknown";
  if (shellMetaRe.test(cmd) || shellParenRe.test(cmd)) return "shell";
  const first = cmd.split(/\s+/)[0].toLowerCase();
  if (riskyInterpreters.has(first) || riskyWrappers.has(first)) return "interpreter";
  if (readOnlyCommands.has(first)) return "read-heavy";
  return "unknown";
}

export function asMarkdownTable(rows) {
  const headers = ["severity", "code", "location", "message"];
  const lines = [
    `| ${headers.join(" | ")} |`,
    `| ${headers.map(() => "---").join(" | ")} |`
  ];
  for (const row of rows) {
    const cols = headers.map((key) => String(row[key] ?? "").replace(/\|/g, "\\|"));
    lines.push(`| ${cols.join(" | ")} |`);
  }
  return lines.join("\n");
}
