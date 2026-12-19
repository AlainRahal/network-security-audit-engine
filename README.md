# network-security-audit-engine

**HTTP Security-Header Auditor, Bitwise IPv4 CIDR / Firewall ACL Analyzer, Shannon-Entropy Leak Scanner & SHA-256 Manifest Verifier** — By **[Alain Rahal](https://alainrahal.github.io/)**

[Engineering Portfolio](https://alainrahal.github.io/projects/) · [LinkedIn](https://www.linkedin.com/in/alain-rahal-it/)

---

## Overview

Modern web and network security failures often come from quiet misconfigurations: an `unsafe-inline` Content-Security-Policy header, a shadowed firewall rule permitting Telnet, a forgotten PEM key in a config file, or a tampered static asset.

**`network-security-audit-engine`** implements four focused, zero-dependency verification modules in Node.js ES Modules—including real 32-bit bitwise IPv4 CIDR containment math (`parseCidr` / `cidrContains`), structured CSP directive parsing (`parseCspHeader`), and timing-safe SHA-256 integrity checks (`crypto.timingSafeEqual`).

---

## Measured Behavior

| Check | Result |
|---|---|
| Automated unit test suite (`node --test`) | **6 / 6 passing** (`CI Run #7`) |
| External runtime dependencies | **0** (Node.js standard library only) |
| Hash verification | Timing-safe `crypto.timingSafeEqual` SHA-256 comparison |
| Tradeoffs & limitations | [DECISIONS.md](DECISIONS.md) |

---

## Capabilities

| Function | Behavior & Verification |
|---|---|
| `auditSecurityHeaders()` & `parseCspHeader()` | Parses semicolon-delimited CSP directives, scores strict CSP/HSTS/Referrer headers (`A+`–`F`), and flags `unsafe-inline` |
| `auditFirewallAclRules()` | Detects `any/any` exposures, exposed Telnet (port 23), rule shadowing, and missing explicit deny tails |
| `parseCidr()` & `cidrContains()` | Real unsigned 32-bit bitwise IPv4 CIDR range parsing and subnet containment checks |
| `scanConfigForLeaks()` | Combines PEM/SNMP/IPv4 patterns with Shannon entropy scoring to flag leaked tokens |
| `verifyIntegrityManifest()` | Verifies file Buffers against expected SHA-256 hex digests using constant-time comparison |

---

## Design Boundaries
- Entropy-based scanning can flag benign high-randomness strings (e.g., public hashes/SRI digests) and miss short weak passwords. IPv6 CIDR parsing is not yet included. See [DECISIONS.md](DECISIONS.md).

## Quick Start

```bash
npm test
node src/cli.js
```

## Contributing
See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).
