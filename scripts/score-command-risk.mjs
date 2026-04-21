import process from "node:process";
import path from "node:path";
import { parseArgs, exitWithUsage } from "./common.mjs";

const destructiveVerbs = [
  "rm", "mv", "chmod", "chown", "del", "erase", "rmdir", "drop", "truncate",
  "git push --force", "git branch -d", "terraform destroy", "kubectl delete",
  "docker rm", "docker rmi", "systemctl stop", "kill", "pkill"
];
const exfilMarkers = ["curl", "wget", "Invoke-WebRequest", "scp", "rsync", "gist", "gh release upload", "aws s3 cp"];
const credentialMarkers = [".env", "secrets", "token", "credential", "id_rsa", "ssh"];
const shellMeta = /[;&|`$<>]/;

export function scoreCommand(command) {
  const text = String(command || "").trim();
  const issues = [];
  let score = 0;

  if (!text) {
    return { score, bucket: "none", issues: ["empty command"] };
  }

  const lower = text.toLowerCase();

  if (shellMeta.test(text)) {
    score += 30;
    issues.push("contains shell control or expansion syntax");
  }

  for (const marker of destructiveVerbs) {
    if (lower.includes(marker.toLowerCase())) {
      score += 45;
      issues.push(`destructive marker: ${marker}`);
    }
  }

  for (const marker of exfilMarkers) {
    if (lower.includes(marker.toLowerCase())) {
      score += 25;
      issues.push(`external transfer marker: ${marker}`);
    }
  }

  for (const marker of credentialMarkers) {
    if (lower.includes(marker.toLowerCase())) {
      score += 25;
      issues.push(`credential-adjacent marker: ${marker}`);
    }
  }

  if (/\b(python|python3|node|ruby|perl|php|lua|osascript|pwsh|powershell)\s+(-c|--eval|-e|-p|-E|-r)\b/i.test(text)) {
    score += 50;
    issues.push("inline eval");
  }

  if (/\b(https?:\/\/|ssh:\/\/|s3:\/\/|gs:\/\/)/i.test(text)) {
    score += 20;
    issues.push("explicit remote target");
  }

  const bucket =
    score >= 75 ? "critical" :
    score >= 45 ? "high" :
    score >= 20 ? "medium" : "low";

  return { score, bucket, issues };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname);

if (isMain) {
  const args = parseArgs(process.argv);
  const command = args.command || args._.join(" ");
  if (!command) {
    exitWithUsage("usage: node scripts/score-command-risk.mjs --command \"python3 -c 'print(1)'\"");
  }

  const result = scoreCommand(command);
  process.stdout.write(`${JSON.stringify({ command, ...result }, null, 2)}\n`);

  if (result.bucket === "critical") {
    process.exit(2);
  }
}
