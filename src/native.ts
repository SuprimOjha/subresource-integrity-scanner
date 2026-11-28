import { pathToFileURL } from "node:url";
import path from "node:path";

export interface NativeReference {
  file: string; line: number; src: string; integrity?: string | null; discoveredBy: string;
}
export interface NativeReport {
  filesScanned: number; references: NativeReference[]; javascriptFiles: string[];
  errors: string[]; fixedFiles: string[];
}
export interface NativeVerification {
  url: string; status: "match" | "mismatch" | "missing" | "unverifiable";
  sha256?: string | null; sha384?: string | null; sha512?: string | null;
  message?: string | null; mismatchedReferences: string[];
}
interface NativeApi {
  scanDirectory(directory: string, ignore: string[]): NativeReport;
  verifyReferences(references: NativeReference[], timeoutMs: number, maxBytes: number): Promise<NativeVerification[]>;
  applyHtmlFixes(references: NativeReference[], timeoutMs: number, maxBytes: number): Promise<string[]>;
}
let cached: Promise<NativeApi> | undefined;
export function getNativeEngine(): Promise<NativeApi> {
  if (!cached) {
    const addonUrl = pathToFileURL(path.resolve(path.dirname(new URL(import.meta.url).pathname), "../native/index.js"));
    cached = import(addonUrl.href).then(module => module as NativeApi).catch(error => {
      const detail = error instanceof Error ? error.message : String(error);
      throw new Error("Rust engine is not built. Run npm run build:native first. " + detail);
    });
  }
  return cached;
}
