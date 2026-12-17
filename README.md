# network-security-audit-engine

Zero-dependency cybersecurity, strict web-header, firewall ACL, and cryptographic integrity auditing toolkit engineered by **[Alain Rahal](https://alainrahal.github.io/)** ([GitHub](https://github.com/AlainRahal) · [LinkedIn](https://www.linkedin.com/in/alain-rahal-it/)).

## Modules
1. **HTTP / Edge Security Header Auditor (`auditSecurityHeaders`):** Evaluates strict Content-Security-Policy (`'self'`, forbids `unsafe-inline`/`unsafe-eval`), HSTS, `Referrer-Policy`, `X-Content-Type-Options`, and `Permissions-Policy`.
2. **Firewall & Network ACL Conflict Analyzer (`auditFirewallAclRules`):** Detects `any/any` exposures, cleartext legacy services (Telnet/FTP/HTTP/SNMPv1-2c), rule shadowing, and missing explicit deny-all tail rules.
3. **Shannon-Entropy Secret & Leak Scanner (`scanConfigForLeaks`):** Flags PEM private keys, high-entropy inline credentials, SNMP community strings, and leaked IPv4 addresses before code or logs leave controlled boundaries.
4. **SHA-256 Manifest Verifier (`verifyIntegrityManifest`):** Timing-safe (`crypto.timingSafeEqual`) cryptographic verification against `sha256-manifest.json`.

## Quick Start
```bash
npm test
node src/cli.js demo-headers
```

## Documentation
- [Architecture & Trust Boundaries](ARCHITECTURE.md)
- [Security Policy](SECURITY.md)

## License
MIT
