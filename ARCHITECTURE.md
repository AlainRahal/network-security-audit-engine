# Architecture — network-security-audit-engine

## System Philosophy
Zero-dependency, deterministic static verification: every audit rule executes locally in memory with no outbound network calls, no telemetry, and no external package supply-chain surface.

## Component Isolation & Data Flow
1. **Header Policy Evaluator (`auditSecurityHeaders`):** Normalizes header keys case-insensitively and computes weighted security posture (`0–100`, grade `A+` through `F`).
2. **ACL Analyzer (`auditFirewallAclRules`):** Walks ordered rule tables top-to-bottom tracking broad selectors to catch shadowed policies (`prior.action` masking downstream rules), exposed cleartext ports, and missing explicit deny-all controls.
3. **Entropy & Pattern Scanner (`scanConfigForLeaks`):** Combines deterministic regex boundaries with Shannon entropy (`>= 2.5` bits/char) to minimize false positives on placeholder variables while catching real keys.
4. **Cryptographic Integrity Engine (`verifyIntegrityManifest`):** Compares SHA-256 digests with `crypto.timingSafeEqual` to eliminate length/timing discrepancies.
