# 🛡️ SRI Scanner

**Catch missing Subresource Integrity (SRI) on third-party scripts before they ship.**

[![Node.js](https://img.shields.io/badge/Node.js-20%2B-339933?logo=node.js&logoColor=white)](https://nodejs.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-strict-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

SRI Scanner is a small, fast command-line audit tool for frontend repositories. It recursively scans HTML files, finds externally hosted `<script src="…">` resources, and reports scripts without an `integrity` attribute or with an unrecognized SRI token format.

## Why this matters

A third-party script executes with the privileges of the page that includes it. If the provider, CDN account, or delivery path is compromised, an attacker may be able to change the JavaScript your users receive — a common ingredient in web-skimming and software supply-chain attacks.

[Subresource Integrity](https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity) lets a browser verify that a fetched resource matches an expected cryptographic hash. When the bytes differ, the browser refuses to execute the resource. Pinning hashes is one useful defense-in-depth control; it does not replace reviewing vendors, limiting third-party code, or using a strong Content Security Policy.

## ✨ Features

- Recursive scan of `.html` and `.htm` files
- Detects external HTTP(S) and protocol-relative script URLs
- Reports missing and malformed-looking `integrity` metadata
- Skips common generated/dependency folders by default
- Color-coded, CI-friendly exit codes
- No network requests: safe for local/offline audits

## Quick Start

Requires **Node.js 20.18.1+**.

```bash
npx github:SuprimOjha/subresource-integrity-scanner .
```

Or install globally:

```bash
npm install --global subresource-integrity-scanner
sri-scan ./public
```

## Usage

```bash
# Scan the current project
sri-scan

# Scan a frontend directory
sri-scan ./public

# Scan one HTML file
sri-scan ./dist/index.html

# Ignore additional directory names
sri-scan . --ignore node_modules,dist,coverage,generated

# Print only PASS or FAIL
sri-scan ./public --quiet

# Show help
sri-scan --help
```

Run from source:

```bash
git clone https://github.com/SuprimOjha/subresource-integrity-scanner.git
cd subresource-integrity-scanner
npm install
npm run build
npm start -- ./path/to/site
```

## Example output

A typical report looks like this (colors are shown as labels here):

```text
  SRI SCANNER  •  third-party script audit
  ────────────────────────────────────────────────────────────────
  Target       ./public
  HTML files   3
  External JS  4

  ✗ 2 issue(s) require attention
  ● MISSING SRI  public/index.html:12
    https://cdn.example.com/widget.js
  ● INVALID SRI  public/about.html:8
    https://analytics.example.net/client.js

  ────────────────────────────────────────────────────────────────
  Result       FAIL
```

## Exit codes

| Code | Meaning |
| ---: | --- |
| `0` | No detected SRI issues |
| `1` | One or more external scripts need SRI attention |
| `2` | Scan/configuration error or one or more files could not be read |

This makes the scanner suitable for CI:

```yaml
- name: Audit third-party scripts
  run: npx github:SuprimOjha/subresource-integrity-scanner ./public
```

## What it checks — and what it doesn't

The scanner statically inspects HTML script elements with a `src` attribute. It recognizes HTTP(S) and protocol-relative URLs as external. It does **not** execute JavaScript, fetch remote resources, inspect scripts dynamically injected at runtime, scan CSS `@import`/stylesheet resources, or prove that a supplied digest matches the remote file. A syntactically plausible hash can still be stale or incorrect.

For each flagged script, obtain the expected SHA-256, SHA-384, or SHA-512 digest from a trusted build/release process and verify it independently. Do not blindly copy hashes from an untrusted page or source.

## Development

```bash
npm install
npm run dev -- ./fixtures
npm run build
npm test
```

Contributions, bug reports, and security-focused improvements are welcome. Please open an issue before starting a large change.

## Security

This tool performs local static analysis and makes no outbound network requests. It is an audit aid, not a complete security guarantee. If you discover a vulnerability in this project, please report it privately to the repository owner rather than opening a public issue with exploit details.

## License

[MIT](LICENSE) © Contributors.
