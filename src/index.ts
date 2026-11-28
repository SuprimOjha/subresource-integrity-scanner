#!/usr/bin/env node
import { Command } from "commander";
import { load } from "cheerio";
import { parse } from "acorn";
import * as walk from "acorn-walk";
import pc from "picocolors";
import { createHash } from "node:crypto";
import { lookup } from "node:dns/promises";
import { readdir, readFile } from "node:fs/promises";
import path from "node:path";
import process from "node:process";
import { isIP } from "node:net";
import { getNativeEngine, type NativeReference } from "./native.js";

type Issue = "missing-integrity" | "invalid-integrity" | "hash-mismatch";
interface ScriptReference { file: string; line: number; src: string; integrity?: string; discoveredBy: "html" | "javascript"; }
interface Finding extends ScriptReference { issue: Issue; }
interface Verification { url: string; status: "match" | "mismatch" | "missing" | "unverifiable"; sha256?: string; sha384?: string; sha512?: string; message?: string; mismatchedReferences?: string[]; }
interface ScanResult { filesScanned: number; scriptsFound: number; findings: Finding[]; verifications: Verification[]; errors: string[]; }
interface Options { ignore: string; verify?: boolean; timeout: string; maxBytes: string; json?: boolean; quiet?: boolean; engine?: string; autoFix?: boolean; }

const DEFAULT_IGNORES = [".git", "node_modules", "dist", "build", "coverage", ".next", ".nuxt"];
const HTML_EXTENSIONS = new Set([".html", ".htm"]);
const JS_EXTENSIONS = new Set([".js", ".mjs", ".cjs"]);
const SRI_PATTERN = /^sha(256|384|512)-([A-Za-z0-9+/]+={0,2})(?:\?.*)?$/;
const MAX_REDIRECTS = 5;

function isExternalUrl(value: string): boolean {
  const src = value.trim();
  if (!src || /^(data|blob|javascript):/i.test(src)) return false;
  if (src.startsWith("//")) return true;
  try { const url = new URL(src); return url.protocol === "http:" || url.protocol === "https:"; }
  catch { return false; }
}
function lineAt(source: string, offset: number): number { return source.slice(0, offset).split("\n").length; }
function validTokens(integrity?: string): Array<{ algorithm: string; digest: string }> {
  if (!integrity) return [];
  const tokens: Array<{ algorithm: string; digest: string }> = [];
  for (const token of integrity.trim().split(/\s+/)) {
    const match = SRI_PATTERN.exec(token);
    if (!match?.[1] || !match[2]) continue;
    const expected = match[1] === "256" ? 32 : match[1] === "384" ? 48 : 64;
    const decoded = Buffer.from(match[2], "base64");
    if (decoded.length === expected && decoded.toString("base64").replace(/=+$/, "") === match[2].replace(/=+$/, "")) tokens.push({ algorithm: "sha" + match[1], digest: match[2] });
  }
  return tokens;
}
function literalString(node: any): string | undefined { return node?.type === "Literal" && typeof node.value === "string" ? node.value : undefined; }
function memberName(node: any): string | undefined {
  if (!node || node.type !== "MemberExpression") return undefined;
  return node.computed ? literalString(node.property) : node.property?.name;
}
function isDocumentCreateScript(node: any): boolean {
  return node?.type === "CallExpression" && node.callee?.type === "MemberExpression"
    && node.callee.object?.name === "document" && memberName(node.callee) === "createElement"
    && literalString(node.arguments?.[0])?.toLowerCase() === "script";
}

/** Statically detects document.createElement("script") followed by literal src assignment. */
function extractDynamicScripts(source: string, file: string): ScriptReference[] {
  let ast: any;
  try { ast = parse(source, { ecmaVersion: "latest", sourceType: "module", locations: true, allowHashBang: true }); }
  catch {
    try { ast = parse(source, { ecmaVersion: "latest", sourceType: "script", locations: true, allowHashBang: true }); }
    catch { return []; }
  }
  const variables = new Set<string>();
  walk.simple(ast, { VariableDeclarator(node: any) {
    if (node.id?.type === "Identifier" && isDocumentCreateScript(node.init)) variables.add(node.id.name);
  }});
  const attributes = new Map<string, { src?: string; integrity?: string; line: number }>();
  const ensure = (name: string, line: number) => {
    const current = attributes.get(name) ?? { line };
    attributes.set(name, current);
    return current;
  };
  if (!variables.size) return [];
  walk.simple(ast, {
    AssignmentExpression(node: any) {
      const left = node.left;
      if (left?.object?.type !== "Identifier" || !variables.has(left.object.name)) return;
      const property = memberName(left);
      const value = literalString(node.right);
      if (!value || (property !== "src" && property !== "integrity")) return;
      const item = ensure(left.object.name, node.loc?.start.line ?? 1);
      if (property === "src") item.src = value; else item.integrity = value;
    },
    CallExpression(node: any) {
      const callee = node.callee;
      if (callee?.type !== "MemberExpression" || callee.object?.type !== "Identifier"
        || !variables.has(callee.object.name) || memberName(callee) !== "setAttribute") return;
      const key = literalString(node.arguments?.[0])?.toLowerCase();
      const value = literalString(node.arguments?.[1]);
      if ((key !== "src" && key !== "integrity") || value === undefined) return;
      const item = ensure(callee.object.name, node.loc?.start.line ?? 1);
      if (key === "src") item.src = value; else item.integrity = value;
    }
  });
  const found: ScriptReference[] = [];
  for (const item of attributes.values()) if (item.src && isExternalUrl(item.src)) {
    found.push({ file, line: item.line, src: item.src, ...(item.integrity ? { integrity: item.integrity } : {}), discoveredBy: "javascript" });
  }
  return found;
}

async function collectFiles(target: string, ignored: Set<string>): Promise<string[]> {
  const absolute = path.resolve(target);
  const stat = await import("node:fs/promises").then(fs => fs.stat(absolute));
  if (stat.isFile()) {
    const ext = path.extname(absolute).toLowerCase();
    if (!HTML_EXTENSIONS.has(ext) && !JS_EXTENSIONS.has(ext)) throw new Error("Expected an HTML or JavaScript file, received: " + target);
    return [absolute];
  }
  if (!stat.isDirectory()) throw new Error("Not a regular file or directory: " + target);
  const files: string[] = [];
  async function visit(directory: string): Promise<void> {
    const entries = await readdir(directory, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const full = path.join(directory, entry.name);
      if (entry.isDirectory()) { if (!ignored.has(entry.name)) await visit(full); }
      else if (entry.isFile()) {
        const ext = path.extname(entry.name).toLowerCase();
        if (HTML_EXTENSIONS.has(ext) || JS_EXTENSIONS.has(ext)) files.push(full);
      }
    }
  }
  await visit(absolute);
  return files;
}
function displayPath(file: string): string { return path.relative(process.cwd(), file) || path.basename(file); }

async function collectReferences(files: string[], result: ScanResult): Promise<ScriptReference[]> {
  const refs: ScriptReference[] = [];
  for (const file of files) {
    let source: string;
    try { source = await readFile(file, "utf8"); }
    catch (error) { result.errors.push(file + ": " + (error instanceof Error ? error.message : String(error))); continue; }
    result.filesScanned++;
    const display = displayPath(file);
    if (JS_EXTENSIONS.has(path.extname(file).toLowerCase())) {
      refs.push(...extractDynamicScripts(source, display));
      continue;
    }
    const $ = load(source);
    let searchFrom = 0;
    $("script[src]").each((_index, element) => {
      const src = $(element).attr("src")?.trim() ?? "";
      if (!isExternalUrl(src)) return;
      const tag = $.html(element) ?? "";
      const offset = source.indexOf(tag, searchFrom);
      if (offset >= 0) searchFrom = offset + tag.length;
      const integrity = $(element).attr("integrity");
      refs.push({ file: display, line: offset >= 0 ? lineAt(source, offset) : 1, src,
        ...(integrity ? { integrity } : {}), discoveredBy: "html" });
    });
    $("script:not([src])").each((_index, element) => {
      const inline = $(element).html() ?? "";
      if (inline.trim()) refs.push(...extractDynamicScripts(inline, display));
    });
  }
  const seen = new Set<string>();
  return refs.filter(ref => {
    const key = ref.file + "\0" + ref.line + "\0" + ref.src;
    if (seen.has(key)) return false;
    seen.add(key); return true;
  });
}

function isPrivateAddress(address: string): boolean {
  const normalized = address.toLowerCase();
  if (normalized === "::1" || normalized === "::" || /^f[cd]/i.test(normalized) || /^fe[89ab]/i.test(normalized)) return true;
  if (normalized.startsWith("::ffff:")) {
    const mapped = normalized.slice(7);
    if (isIP(mapped) === 4) return isPrivateAddress(mapped);
    const hex = mapped.split(":");
    if (hex.length === 2) {
      const first = parseInt(hex[0]!, 16), second = parseInt(hex[1]!, 16);
      return isPrivateAddress([first >> 8, first & 255, second >> 8, second & 255].join("."));
    }
  }
  if (isIP(normalized) === 6 && (!/^2[0-9a-f]{3}:/i.test(normalized) || normalized.startsWith("2001:db8:"))) return true;
  if (address.includes(".")) {
    const p = address.split(".").map(Number);
    if (p.length !== 4 || p.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return true;
    const a = p[0]!, b = p[1]!;
    return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254)
      || (a === 172 && b >= 16 && b <= 31) || (a === 192 && (b === 0 || b === 168))
      || (a === 198 && (b === 18 || b === 19)) || (a === 203 && b === 0)
      || a >= 224 || (a === 100 && b >= 64 && b <= 127);
  }
  return false;
}
async function assertPublicUrl(raw: string): Promise<URL> {
  const url = new URL(raw.startsWith("//") ? "https:" + raw : raw);
  if (url.protocol !== "https:" && url.protocol !== "http:") throw new Error("Only HTTP(S) URLs can be verified.");
  if (url.username || url.password) throw new Error("URLs containing credentials are not allowed.");
  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local")) throw new Error("Local network destinations are blocked.");
  if (isIP(host)) {
    if (isPrivateAddress(host)) throw new Error("Private or reserved IP destinations are blocked.");
  } else {
    const addresses = await lookup(host, { all: true, verbatim: true });
    if (!addresses.length || addresses.some(entry => isPrivateAddress(entry.address))) throw new Error("Host resolves to a private or reserved IP address; request blocked.");
  }
  return url;
}
async function downloadRemote(url: URL, timeout: number, maxBytes: number): Promise<Uint8Array> {
  let current = url;
  for (let redirect = 0; redirect <= 5; redirect++) {
    await assertPublicUrl(current.href);
    const response = await fetch(current, { redirect: "manual", signal: AbortSignal.timeout(timeout),
      headers: { "user-agent": "sri-scanner/1.1", accept: "application/javascript, text/javascript, */*;q=0.1" } });
    if ([301, 302, 303, 307, 308].includes(response.status)) {
      const location = response.headers.get("location");
      if (!location) throw new Error("Redirect response did not include a Location header.");
      if (redirect === 5) throw new Error("Too many redirects.");
      current = new URL(location, current); continue;
    }
    if (!response.ok) throw new Error("HTTP " + response.status + " " + response.statusText);
    const length = Number(response.headers.get("content-length") ?? 0);
    if (length > maxBytes) throw new Error("Remote file exceeds the " + maxBytes + "-byte download limit.");
    if (!response.body) throw new Error("Remote response did not contain a body.");
    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      while (true) {
        const part = await reader.read();
        if (part.done) break;
        total += part.value.byteLength;
        if (total > maxBytes) { await reader.cancel(); throw new Error("Remote file exceeds the " + maxBytes + "-byte download limit."); }
        chunks.push(part.value);
      }
    } finally { reader.releaseLock(); }
    const bytes = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
    return bytes;
  }
  throw new Error("Redirect limit exceeded.");
}
function calculateHashes(bytes: Uint8Array): Record<string, string> {
  return { sha256: createHash("sha256").update(bytes).digest("base64"),
    sha384: createHash("sha384").update(bytes).digest("base64"),
    sha512: createHash("sha512").update(bytes).digest("base64") };
}
async function verifyRemote(refs: ScriptReference[], timeout: number, maxBytes: number): Promise<Verification[]> {
  const groups = new Map<string, ScriptReference[]>();
  for (const ref of refs) {
    const url = ref.src.startsWith("//") ? "https:" + ref.src : ref.src;
    const group = groups.get(url) ?? []; group.push(ref); groups.set(url, group);
  }
  const results: Verification[] = [];
  for (const [url, group] of groups) {
    try {
      const hashes = calculateHashes(await downloadRemote(new URL(url), timeout, maxBytes));
      const declarations = group.flatMap(ref => validTokens(ref.integrity));
      const missing = group.some(ref => !ref.integrity);
      const invalid = group.some(ref => Boolean(ref.integrity) && validTokens(ref.integrity).length === 0);
      const strength = { sha256: 1, sha384: 2, sha512: 3 } as const;
      const mismatchedReferences = group.filter(ref => {
        const tokens = validTokens(ref.integrity);
        if (!tokens.length) return false;
        const strongest = Math.max(...tokens.map(token => strength[token.algorithm as keyof typeof strength]));
        return !tokens.filter(token => strength[token.algorithm as keyof typeof strength] === strongest)
          .some(token => hashes[token.algorithm] === token.digest);
      }).map(ref => ref.file + ":" + ref.line);
      const allDeclaredMatch = declarations.length > 0 && mismatchedReferences.length === 0;
      const status = mismatchedReferences.length ? "mismatch" : allDeclaredMatch && !missing && !invalid ? "match" : "missing";
      results.push({ url, status, ...hashes,
        ...(mismatchedReferences.length ? { mismatchedReferences } : {}),
        ...(status !== "match" ? { message: mismatchedReferences.length
          ? "One or more declared SRI digests do not match the downloaded bytes."
          : missing ? "Downloaded; one or more script references have no integrity attribute. Candidate hashes are shown."
          : invalid ? "No valid SRI token is declared. Candidate hashes are shown."
          : "No usable SRI token is declared." } : {}) });
    } catch (error) {
      results.push({ url, status: "unverifiable", message: error instanceof Error ? error.message : String(error) });
    }
  }
  return results;
}
async function scan(target: string, ignored: Set<string>, verify: boolean, timeout: number, maxBytes: number): Promise<ScanResult> {
  const result: ScanResult = { filesScanned: 0, scriptsFound: 0, findings: [], verifications: [], errors: [] };
  const refs = await collectReferences(await collectFiles(target, ignored), result);
  result.scriptsFound = refs.length;
  for (const ref of refs) {
    if (!ref.integrity) result.findings.push({ ...ref, issue: "missing-integrity" });
    else if (!validTokens(ref.integrity).length) result.findings.push({ ...ref, issue: "invalid-integrity" });
  }
  if (verify) {
    result.verifications = await verifyRemote(refs, timeout, maxBytes);
    for (const item of result.verifications.filter(v => v.status === "mismatch")) {
      const mismatches = new Set(item.mismatchedReferences ?? []);
      for (const ref of refs.filter(r => (r.src.startsWith("//") ? "https:" + r.src : r.src) === item.url
        && mismatches.has(r.file + ":" + r.line))) {
        result.findings.push({ ...ref, issue: "hash-mismatch" });
      }
    }
  }
  return result;
}

async function scanWithRust(target: string, ignored: Set<string>, verify: boolean, timeout: number, maxBytes: number, autoFix: boolean): Promise<ScanResult> {
  const native = await getNativeEngine();
  const report = native.scanDirectory(path.resolve(target), [...ignored]);
  const jsResult: ScanResult = { filesScanned: 0, scriptsFound: 0, findings: [], verifications: [], errors: [] };
  const result: ScanResult = { filesScanned: report.filesScanned, scriptsFound: 0, findings: [], verifications: [], errors: [...report.errors] };
  const jsRefs = await collectReferences(report.javascriptFiles, jsResult);
  const htmlRefs: ScriptReference[] = report.references.map(ref => ({
    file: displayPath(ref.file), line: ref.line, src: ref.src,
    ...(ref.integrity ? { integrity: ref.integrity } : {}), discoveredBy: "html"
  }));
  const refs = [...htmlRefs, ...jsRefs];
  result.errors.push(...jsResult.errors);
  result.filesScanned += jsResult.filesScanned;
  result.scriptsFound = refs.length;
  for (const ref of refs) {
    if (!ref.integrity) result.findings.push({ ...ref, issue: "missing-integrity" });
    else if (!validTokens(ref.integrity).length) result.findings.push({ ...ref, issue: "invalid-integrity" });
  }
  const nativeRefs: NativeReference[] = refs.map(ref => ({
    file: ref.file, line: ref.line, src: ref.src,
    ...(ref.integrity ? { integrity: ref.integrity } : {}), discoveredBy: ref.discoveredBy
  }));
  if (verify || autoFix) {
    result.verifications = await native.verifyReferences(nativeRefs, timeout, maxBytes);
    for (const item of result.verifications.filter(v => v.status === "mismatch")) {
      const bad = new Set(item.mismatchedReferences);
      for (const ref of refs.filter(x => (x.src.startsWith("//") ? "https:" + x.src : x.src) === item.url && bad.has(x.file + ":" + x.line))) {
        result.findings.push({ ...ref, issue: "hash-mismatch" });
      }
    }
  }
  if (autoFix) {
    const missingHtml = nativeRefs.filter(ref => ref.discoveredBy === "html" && !ref.integrity);
    if (missingHtml.length) {
      const fixed = await native.applyHtmlFixes(missingHtml, timeout, maxBytes);
      if (fixed.length) {
        const refreshed = native.scanDirectory(path.resolve(target), [...ignored]);
        const after = refreshed.references.map(ref => ({ file: displayPath(ref.file), line: ref.line, src: ref.src, ...(ref.integrity ? { integrity: ref.integrity } : {}), discoveredBy: "html" as const }));
        const combinedAfter: ScriptReference[] = [...after, ...jsRefs];
        result.findings = combinedAfter.flatMap(ref => !ref.integrity ? [{ ...ref, issue: "missing-integrity" as const }] : !validTokens(ref.integrity).length ? [{ ...ref, issue: "invalid-integrity" as const }] : []);
        result.filesScanned = refreshed.filesScanned + jsResult.filesScanned;
        result.scriptsFound = combinedAfter.length;
        result.errors.push(...refreshed.errors);
      }
    }
  }
  return result;
}

function printReport(result: ScanResult, target: string, verify: boolean): void {
  const rule = pc.dim("─".repeat(68));
  console.log("\n" + pc.bold(pc.cyan("  SRI SCANNER")) + pc.dim("  •  frontend supply-chain audit"));
  console.log(rule);
  console.log("  Target          " + pc.white(target));
  console.log("  Source files    " + pc.white(String(result.filesScanned)));
  console.log("  External JS     " + pc.white(String(result.scriptsFound)));
  if (result.findings.length) {
    console.log(pc.red(pc.bold("\n  ✗ " + result.findings.length + " issue(s) found")));
    for (const finding of result.findings) {
      console.log("  " + pc.red("●") + " " + pc.bold(finding.issue.replaceAll("-", " ").toUpperCase())
        + " " + pc.dim(finding.file + ":" + finding.line) + " " + pc.dim("[" + finding.discoveredBy + "]"));
      console.log("    " + pc.yellow(finding.src));
    }
  } else console.log(pc.green("\n  ✓ No SRI issues detected in discovered script references."));
  if (verify) {
    console.log(pc.bold("\n  REMOTE HASH VERIFICATION"));
    for (const item of result.verifications) {
      const color = item.status === "match" ? pc.green : item.status === "unverifiable" ? pc.yellow : pc.red;
      console.log("  " + color(item.status.toUpperCase()) + " " + item.url);
      if (item.message) console.log("    " + pc.dim(item.message));
      if (item.sha384) console.log("    " + pc.dim("sha384-" + item.sha384));
    }
  }
  if (result.errors.length) {
    console.log(pc.yellow("\n  ⚠ " + result.errors.length + " file(s) could not be read:"));
    for (const error of result.errors) console.log("    " + pc.dim(error));
  }
  console.log("\n" + rule);
  const verificationFailed = result.verifications.some(item => item.status === "unverifiable");
  const finalStatus = result.errors.length || verificationFailed ? pc.yellow("ERROR") : result.findings.length ? pc.red("FAIL") : pc.green("PASS");
  console.log("  Result          " + finalStatus + "\n");
}

const program = new Command();
program.name("sri-scan")
  .description("Audit HTML and JavaScript for third-party scripts missing or failing Subresource Integrity.")
  .version("1.1.0")
  .argument("[target]", "HTML/JavaScript file or directory to scan", ".")
  .option("--ignore <names>", "Comma-separated directory names to ignore", DEFAULT_IGNORES.join(","))
  .option("--verify", "Fetch external scripts and verify declared SRI hashes (network requests)")
  .option("--timeout <ms>", "Per-request timeout in milliseconds", "10000")
  .option("--max-bytes <bytes>", "Maximum download size per remote script", "5242880")
  .option("--json", "Print machine-readable JSON")
  .option("--quiet", "Only print final PASS or FAIL")
  .option("--engine <engine>", "Execution engine: typescript or rust", "typescript")
  .option("--auto-fix", "Add remotely verified SHA-384 SRI to HTML tags missing integrity (Rust engine only)");
program.showHelpAfterError().parse();
const options = program.opts<Options>();
const target = program.args[0] ?? ".";
const ignored = new Set(options.ignore.split(",").map(name => name.trim()).filter(Boolean));
const timeout = Number(options.timeout);
const maxBytes = Number(options.maxBytes);
if (!Number.isInteger(timeout) || timeout < 1 || !Number.isInteger(maxBytes) || maxBytes < 1) {
  console.error(pc.red("Error: --timeout and --max-bytes must be positive integers."));
  process.exitCode = 2;
} else {
  try {
    if (options.engine !== "typescript" && options.engine !== "rust") throw new Error("--engine must be typescript or rust.");
    if (options.autoFix && options.engine !== "rust") throw new Error("--auto-fix requires --engine rust.");
    const result = options.engine === "rust"
      ? await scanWithRust(target, ignored, Boolean(options.verify), timeout, maxBytes, Boolean(options.autoFix))
      : await scan(target, ignored, Boolean(options.verify), timeout, maxBytes);
    if (options.json) console.log(JSON.stringify(result, null, 2));
    else if (options.quiet) console.log(result.errors.length || result.verifications.some(item => item.status === "unverifiable") ? "ERROR" : result.findings.length ? "FAIL" : "PASS");
    else printReport(result, target, Boolean(options.verify));
    if (result.errors.length || result.verifications.some(item => item.status === "unverifiable")) process.exitCode = 2;
    else if (result.findings.length) process.exitCode = 1;
  } catch (error) {
    console.error(pc.red("Error: " + (error instanceof Error ? error.message : String(error))));
    process.exitCode = 2;
  }
}
