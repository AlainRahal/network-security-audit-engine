# Architecture Decisions & Known Limitations

## 1. Bitwise IPv4 CIDR & Real CSP Directive Parsing
- **Decision:** Added `parseCidr()`, `cidrContains()`, and `parseCspHeader()` in `src/audit.js` so subnet containment and Content-Security-Policy checks operate on parsed structures rather than flat string matching.
- **Known Limitation:** IPv6 CIDR parsing is not yet included in `parseCidr()`.

## 2. Entropy-Based Secret Scanning Tradeoffs
- **Decision:** `scanConfigForLeaks()` uses Shannon entropy (`> 3.8`) alongside explicit PEM/SNMP patterns.
- **Known Limitation:** Entropy alone can flag benign high-randomness strings (such as public hashes or base64 SRI digests) as false positives, and can miss short/low-entropy passwords. Always review findings with human context.
