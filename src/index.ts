#!/usr/bin/env node
import { Command } from "commander";
import { load } from "cheerio";
import pc from "picocolors";
import { readdir, readFile } from "node:fs/promises";
import path from "node:path";
import process from "node:process";

interface Finding {
  file: string;
  line: number;
  src: string;
  reason: "missing-integrity" | "invalid-integrity";
}
interface ScanResult {
  filesScanned: number;
  scriptsFound: number;
  findings: Finding[];
  errors: string[];
}

const DEFAULT_IGNORES = new Set([".git", "node_modules", "dist", "build", "coverage", ".next", ".nuxt"]);
const HTML_EXTENSIONS = new Set([".html", ".htm"]);
const SRI_TOKEN = /^(sha256|sha384|sha512)-[A-Za-z0-9+/]+={0,2}(?:\?.*)?$/;

function isExternalScript(src: string): boolean {
  const value = src.trim();
  if (!value || value.startsWith("#") || value.startsWith("/") && !value.startsWith("//")) return false;
  if (/^(data|blob|javascript):/i.test(value)) return false;
  if (/^[a-z][a-z\d+.-]*:/i.test(value)) return /^https?:/i.test(value);
  return value.startsWith("//");
}

function hasValidIntegrity(value: string | undefined): boolean {
  if (!value?.trim()) return false;
  return value.trim().split(/\s+/).some((token) => {
    const match = SRI_TOKEN.exec(token);
    if (!match) return false;
    const algorithm = match[1];
    const digest = match[2];
    if (!algorithm || !digest) return false;
    const expectedBytes = algorithm === "256" ? 32 : algorithm === "384" ? 48 : 64;
    const decoded = Buffer.from(digest, "base64");
    // Reject malformed or truncated digests, not merely unknown algorithm labels.
    return decoded.length === expectedBytes && decoded.toString("base64") === digest;
  });
}

async function collectHtmlFiles(target: string, ignore: Set<string>): Promise<string[]> {
  const absolute = path.resolve(target);
  const stat = await import("node:fs/promises").then((fs) => fs.stat(absolute));
  if (stat.isFile()) {
    if (!HTML_EXTENSIONS.has(path.extname(absolute).toLowerCase())) {
      throw new Error(`Expected an .html or .htm file, received: ${target}`);
    }
    return [absolute];
  }
  if (!stat.isDirectory()) throw new Error(`Not a regular file or directory: ${target}`);

  const found: string[] = [];
  async function walk(directory: string): Promise<void> {
    const entries = await readdir(directory, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue; // Avoid escaping the selected scan root.
      if (entry.isDirectory()) {
        if (!ignore.has(entry.name)) await walk(path.join(directory, entry.name));
      } else if (entry.isFile() && HTML_EXTENSIONS.has(path.extname(entry.name).toLowerCase())) {
        found.push(path.join(directory, entry.name));
      }
    }
  }
  await walk(absolute);
  return found;
}

async function scan(target: string, ignore: Set<string>): Promise<ScanResult> {
  const files = await collectHtmlFiles(target, ignore);
  const result: ScanResult = { filesScanned: 0, scriptsFound: 0, findings: [], errors: [] };
  for (const file of files) {
    let html: string;
    try {
      html = await readFile(file, "utf8");
    } catch (error) {
      result.errors.push(`${file}: ${error instanceof Error ? error.message : String(error)}`);
      continue;
    }
    result.filesScanned += 1;
    const $ = load(html);
    $("script[src]").each((_index, element) => {
      const src = $(element).attr("src")?.trim() ?? "";
      if (!isExternalScript(src)) return;
      result.scriptsFound += 1;
      const integrity = $(element).attr("integrity");
      if (!integrity?.trim()) {
        result.findings.push({ file: path.relative(process.cwd(), file), line: findLine(html, src), src, reason: "missing-integrity" });
      } else if (!hasValidIntegrity(integrity)) {
        result.findings.push({ file: path.relative(process.cwd(), file), line: findLine(html, src), src, reason: "invalid-integrity" });
      }
    });
  }
  return result;
}

/** Best-effort source line lookup; handles common quoted src attributes. */
function findLine(html: string, src: string): number {
  const escaped = src.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const match = new RegExp(`<script\\b[^>]*\\bsrc\\s*=\\s*(["'])${escaped}\\1`, "i").exec(html);
  return match ? html.slice(0, match.index).split("\n").length : 1;
}

function printReport(result: ScanResult, root: string): void {
  const rule = pc.dim("─".repeat(64));
  console.log();
  console.log(pc.bold(pc.cyan("  SRI SCANNER")) + pc.dim("  •  third-party script audit"));
  console.log(rule);
  console.log(`  Target       ${pc.white(root)}`);
  console.log(`  HTML files   ${pc.white(String(result.filesScanned))}`);
  console.log(`  External JS  ${pc.white(String(result.scriptsFound))}`);
  console.log();
  if (result.findings.length === 0) {
    console.log(pc.green("  ✓ No missing or malformed SRI attributes detected."));
  } else {
    console.log(pc.red(pc.bold(`  ✗ ${result.findings.length} issue(s) require attention`)));
    for (const finding of result.findings) {
      const label = finding.reason === "missing-integrity" ? "MISSING SRI" : "INVALID SRI";
      console.log(`  ${pc.red("●")} ${pc.bold(label)} ${pc.dim(`${finding.file}:${finding.line}`)}`);
      console.log(`    ${pc.yellow(finding.src)}`);
    }
  }
  if (result.errors.length) {
    console.log();
    console.log(pc.yellow(`  ⚠ ${result.errors.length} file(s) could not be read:`));
    for (const error of result.errors) console.log(`    ${pc.dim(error)}`);
  }
  console.log();
  console.log(rule);
  console.log(`  Result       ${result.findings.length ? pc.red("FAIL") : pc.green("PASS")}`);
  console.log();
}

const program = new Command();
program
  .name("sri-scan")
  .description("Find external HTML scripts that are missing valid Subresource Integrity metadata.")
  .version("1.0.0")
  .argument("[target]", "HTML file or directory to scan", ".")
  .option("--ignore <names>", "Comma-separated directory names to ignore", [...DEFAULT_IGNORES].join(","))
  .option("--quiet", "Only print the final pass/fail result")
  .showHelpAfterError();

program.parse();
const options = program.opts<{ ignore: string; quiet?: boolean }>();
const target = program.args[0] ?? ".";
const ignored = new Set(options.ignore.split(",").map((name) => name.trim()).filter(Boolean));

try {
  const result = await scan(target, ignored);
  if (options.quiet) {
    console.log(result.findings.length ? "FAIL" : "PASS");
  } else {
    printReport(result, target);
  }
  if (result.errors.length) process.exitCode = 2;
  else if (result.findings.length) process.exitCode = 1;
} catch (error) {
  console.error(pc.red(`Error: ${error instanceof Error ? error.message : String(error)}`));
  process.exitCode = 2;
}
