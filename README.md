# 🛡️ SRI Scanner

**Audit third-party JavaScript in your frontend for missing, malformed, or incorrect Subresource Integrity metadata.**

[![Node.js](https://img.shields.io/badge/Node.js-20%2B-339933?logo=node.js&logoColor=white)](https://nodejs.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-strict-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

SRI Scanner is a command-line security auditing tool for frontend repositories. It scans HTML and JavaScript source, detects statically resolvable third-party script loads, checks SRI declarations, and can optionally download remote scripts to calculate and verify their cryptographic hashes.

## Why SRI matters

A third-party script runs with the privileges of the page that includes it. If a CDN, vendor account, or delivery path is compromised, malicious JavaScript can be delivered to your users. [Subresource Integrity](https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity) lets browsers compare fetched bytes against a cryptographic digest and refuse execution when the bytes do not match.

SRI is defense in depth. It does not replace vendor review, a restrictive Content Security Policy, dependency hygiene, or monitoring.

## Features

- Recursively scans `.html`, `.htm`, `.js`, `.mjs`, and `.cjs` files.
- Finds external HTTP(S) and protocol-relative script references in HTML.
- Detects common dynamic script-loading patterns using JavaScript AST parsing:
  - `document.createElement("script")`
  - `script.src = "https://…"`
  - `script.setAttribute("src", "https://…")`
  - literal `integrity` assignment and `setAttribute`.
- Validates SRI token syntax and digest length for SHA-256, SHA-384, and SHA-512.
- Optional real remote-byte verification with `--verify`.
- Calculates candidate hashes when a remote script has no valid declared hash.
- Handles redirects with a bounded redirect count.
- Blocks localhost, private/reserved IP destinations, and DNS names resolving to private/reserved addresses during verification.
- Limits request duration and downloaded response size.
- Supports readable terminal output and machine-readable JSON.
- CI-friendly exit codes.

## Rust execution engine

The TypeScript engine remains the default and preserves the existing AST-based JavaScript detection. An optional Rust engine is available through N-API-RS for directory traversal, HTML script discovery, remote-byte hashing, and HTML auto-fixing:

```bash
npm install
npm run build

node dist/index.js ./public --engine rust
node dist/index.js ./public --engine rust --verify
node dist/index.js ./public --engine rust --auto-fix
```

The Rust path continues to run the TypeScript AST pass over JavaScript files, preserving common statically resolvable dynamic-script detection. Auto-fix never overwrites an existing integrity attribute; it calculates a candidate SHA-384 digest from fetched bytes and modifies only HTML script tags whose integrity attribute is absent. Review changes before committing.

The native verifier blocks literal private/reserved destinations and rejects hostnames when DNS lookup returns private/reserved addresses. DNS is checked before the HTTP request, but this is not a substitute for network-level egress isolation against DNS rebinding or hostile routing. Redirects are disabled in the native verifier.

## Requirements

- Node.js **20.18.1 or newer**.
- Network access is needed only when using `--verify`.

## Run from GitHub

No npm publication is required. Clone the repository and run it locally:

```bash
git clone https://github.com/SuprimOjha/subresource-integrity-scanner.git
cd subresource-integrity-scanner
npm install
npm run build
node dist/index.js ./path/to/frontend
```

You can also run the repository package directly with npx:

```bash
npx github:SuprimOjha/subresource-integrity-scanner ./path/to/frontend
```

## Usage

```bash
# Scan current directory
sri-scan .

# Scan a production build
sri-scan ./dist

# Scan a single HTML or JavaScript file
sri-scan ./public/index.html
sri-scan ./src/loader.js

# Include a real remote fetch and hash comparison
sri-scan ./dist --verify

# Tune network safeguards
sri-scan ./dist --verify --timeout 15000 --max-bytes 10485760

# JSON output for other tools
sri-scan ./dist --json

# Ignore additional directory names
sri-scan . --ignore node_modules,dist,coverage,generated

# Minimal CI output
sri-scan ./dist --quiet

# Help
sri-scan --help
```

## Remote hash verification

By default, SRI Scanner does not make network requests. Use `--verify` to opt in.

For each discovered external script URL, the scanner:

1. Fetches the remote resource over HTTP(S).
2. Follows at most five redirects, validating each destination.
3. Enforces a 10-second default timeout and 5 MiB default response-size limit.
4. Computes SHA-256, SHA-384, and SHA-512 over the exact downloaded response bytes.
5. Compares the strongest declared SRI algorithm against the downloaded content, following browser SRI algorithm selection rules.
6. Reports a match, missing declaration, mismatch, or unverifiable resource.

Example:

```bash
sri-scan ./dist --verify
```

If a resource is missing SRI, the report prints a candidate `sha384-…` digest. Review the source and publisher independently before adding it to your application. Do not blindly trust a hash generated from a URL you have not verified.

### Network safety

Remote verification is a network operation and should be used thoughtfully, especially on untrusted repositories. The scanner blocks common private/reserved destinations, rejects URL credentials, re-checks redirect destinations, and caps time and bytes. These are defense-in-depth checks, not a guarantee against every DNS rebinding or network-layer attack. Run verification in an appropriately isolated environment if scanning untrusted projects.

## Dynamic JavaScript detection: scope

This is static analysis, not a browser runtime. The scanner detects common patterns when the script element, URL, and integrity value are statically visible. It cannot reliably resolve:

- URLs assembled from variables, template expressions, API responses, or runtime configuration.
- Aliased references and complex control/data flow.
- Scripts injected by code loaded from a remote bundle that is not present in the scanned source tree.
- Framework-specific runtime loaders, workers, eval-generated code, or browser extensions.
- Every syntax extension (for example TypeScript or JSX source files are not parsed as JavaScript inputs).

A dynamic script URL that cannot be resolved statically may not be reported. For comprehensive runtime coverage, combine static scanning with browser instrumentation or an end-to-end test that observes network requests.

## Example output

```text
  SRI SCANNER  •  frontend supply-chain audit
  Target          ./dist
  Source files    8
  External JS     3

  ✗ 2 issue(s) found
  ● MISSING INTEGRITY public/index.html:12 [html]
    https://cdn.example.com/widget.js
  ● HASH MISMATCH src/loader.js:7 [javascript]
    https://cdn.example.net/client.js

  REMOTE HASH VERIFICATION
  MATCH https://cdn.example.org/vendor.js

  Result          FAIL
```

## Exit codes

| Code | Meaning |
| ---: | --- |
| `0` | No detected SRI issues and no scan/verification errors |
| `1` | One or more missing, malformed, or mismatched SRI declarations |
| `2` | Scan error, unreadable file, invalid option, or remote resource could not be verified |

An unverifiable remote resource returns exit code 2 so CI does not silently treat a failed verification as a pass.

## GitHub Actions

```yaml
name: Frontend security audit
on:
  pull_request:
  push:
    branches: [main]

jobs:
  sri-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - run: npm install
      - run: npm run check
      - name: Scan built frontend
        run: node dist/index.js ./public --verify
```

For reproducible CI, generate and commit a `package-lock.json` and then use `npm ci`; the current repository workflow uses `npm install` because a lockfile has not been committed yet. Remote verification can fail when a CDN is unavailable, blocks CI traffic, or changes its response; treat those failures as actionable verification results.

## Development

```bash
npm install
npm run dev -- ./fixtures
npm run build
npm test
npm run check
```

Tests use Node's built-in test runner and temporary fixtures.

## Limitations

- Static analysis cannot prove that all runtime script loads were discovered.
- Remote hashes prove only that the downloaded bytes match the declared digest at verification time; they do not prove that the publisher or resource is trustworthy.
- Some CDNs vary content by geography, headers, cookies, or time. Verification checks the response received from the current environment.
- The scanner audits script resources, not every SRI-capable resource type such as stylesheets, fonts, images, or worker imports.

## Security reporting

Please report suspected vulnerabilities privately to the repository owner rather than publishing exploit details in an issue.

## License

[MIT](LICENSE) © Contributors.
