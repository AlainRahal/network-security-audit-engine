import crypto from 'node:crypto';

/**
 * Compute Shannon entropy (bits per character) for secret leak detection.
 * @param {string} value
 * @returns {number}
 */
export function shannonEntropy(value) {
  if (!value || value.length === 0) return 0;
  const counts = new Map();
  for (const ch of value) {
    counts.set(ch, (counts.get(ch) || 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / value.length;
    entropy -= p * Math.log2(p);
  }
  return Math.round(entropy * 1000) / 1000;
}

/**
 * Audit HTTP / meta security headers against strict zero-trust web baselines.
 * @param {Record<string, string>} headers Case-insensitive map of response/meta headers
 * @returns {{ score: number, maxScore: number, grade: string, findings: Array<{ control: string, severity: string, message: string }> }}
 */
export function auditSecurityHeaders(headers) {
  const norm = {};
  for (const [k, v] of Object.entries(headers || {})) {
    norm[k.toLowerCase()] = String(v);
  }

  let score = 0;
  const maxScore = 100;
  const findings = [];

  const csp = norm['content-security-policy'] || '';
  if (!csp) {
    findings.push({ control: 'CSP', severity: 'HIGH', message: 'Missing Content-Security-Policy header or meta directive.' });
  } else {
    let cspPts = 35;
    if (/unsafe-inline|unsafe-eval/i.test(csp)) {
      cspPts -= 20;
      findings.push({ control: 'CSP', severity: 'HIGH', message: 'CSP allows unsafe-inline or unsafe-eval script/style execution.' });
    }
    if (!/default-src\s+'self'/i.test(csp)) {
      cspPts -= 10;
      findings.push({ control: 'CSP', severity: 'MEDIUM', message: "CSP should anchor default-src to 'self'." });
    }
    if (!/object-src\s+'none'/i.test(csp) || !/base-uri\s+'self'/i.test(csp)) {
      cspPts -= 5;
      findings.push({ control: 'CSP', severity: 'LOW', message: "CSP should set object-src 'none' and base-uri 'self'." });
    }
    score += Math.max(0, cspPts);
  }

  const hsts = norm['strict-transport-security'] || '';
  if (/max-age=(\d+)/i.test(hsts) && Number(RegExp.$1) >= 31536000) {
    score += 20;
  } else {
    findings.push({ control: 'HSTS', severity: 'MEDIUM', message: 'Enforce Strict-Transport-Security with max-age >= 31536000.' });
  }

  const referrer = norm['referrer-policy'] || '';
  if (/^(no-referrer|strict-origin-when-cross-origin|same-origin)$/i.test(referrer.trim())) {
    score += 15;
  } else {
    findings.push({ control: 'Referrer-Policy', severity: 'LOW', message: 'Set Referrer-Policy to strict-origin-when-cross-origin or no-referrer.' });
  }

  if ((norm['x-content-type-options'] || '').toLowerCase() === 'nosniff') {
    score += 15;
  } else {
    findings.push({ control: 'X-Content-Type-Options', severity: 'LOW', message: 'Set X-Content-Type-Options: nosniff.' });
  }

  if ((norm['permissions-policy'] || '').trim().length > 0) {
    score += 15;
  } else {
    findings.push({ control: 'Permissions-Policy', severity: 'LOW', message: 'Explicitly disable unused browser APIs via Permissions-Policy.' });
  }

  const grade = score >= 90 ? 'A+' : score >= 80 ? 'A' : score >= 65 ? 'B' : score >= 50 ? 'C' : 'F';
  return { score, maxScore, grade, findings };
}

const INSECURE_PORTS = new Map([
  [21, 'FTP (cleartext credentials/transfer)'],
  [23, 'Telnet (unencrypted management)'],
  [80, 'HTTP (cleartext transport)'],
  [161, 'SNMPv1/v2c (community string exposure)'],
  [3389, 'RDP exposed directly without VPN/bastion']
]);

/**
 * Analyze firewall / network ACL rules for over-permissive policies, cleartext ports,
 * rule shadowing, and missing explicit deny-all tail rule.
 * @param {Array<{ id: string, action: 'allow'|'deny', src: string, dst: string, port: number|string, protocol?: string }>} rules
 */
export function auditFirewallAclRules(rules) {
  if (!Array.isArray(rules) || rules.length === 0) {
    throw new Error('At least one ACL rule is required.');
  }

  const findings = [];
  const seenBroadRules = [];

  for (const rule of rules) {
    const src = String(rule.src || '').trim();
    const dst = String(rule.dst || '').trim();
    const port = rule.port === 'any' || rule.port === '*' ? 'any' : Number(rule.port);

    if (rule.action === 'allow' && (src === '0.0.0.0/0' || src === 'any') && (dst === '0.0.0.0/0' || dst === 'any') && port === 'any') {
      findings.push({ ruleId: rule.id, severity: 'CRITICAL', type: 'OVERPERMISSIVE_ANY_ANY', message: 'Permits all traffic from any source to any destination on any port.' });
    }

    if (rule.action === 'allow' && typeof port === 'number' && INSECURE_PORTS.has(port) && (src === '0.0.0.0/0' || src === 'any')) {
      findings.push({ ruleId: rule.id, severity: 'HIGH', type: 'CLEARTEXT_OR_EXPOSED_PORT', message: `Exposes port ${port} (${INSECURE_PORTS.get(port)}) to untrusted sources.` });
    }

    for (const prior of seenBroadRules) {
      const sameAction = prior.action === rule.action || (prior.action === 'deny' && rule.action === 'allow');
      const srcShadow = prior.src === '0.0.0.0/0' || prior.src === 'any' || prior.src === src;
      const dstShadow = prior.dst === '0.0.0.0/0' || prior.dst === 'any' || prior.dst === dst;
      const portShadow = prior.port === 'any' || prior.port === '*' || String(prior.port) === String(port);
      if (sameAction && srcShadow && dstShadow && portShadow) {
        findings.push({ ruleId: rule.id, severity: 'MEDIUM', type: 'SHADOWED_RULE', message: `Rule "${rule.id}" is shadowed by broader earlier rule "${prior.id}".` });
        break;
      }
    }

    if (src === '0.0.0.0/0' || src === 'any' || dst === '0.0.0.0/0' || dst === 'any' || port === 'any') {
      seenBroadRules.push(rule);
    }
  }

  const last = rules[rules.length - 1];
  const hasExplicitDenyTail =
    last.action === 'deny' &&
    (last.src === '0.0.0.0/0' || last.src === 'any') &&
    (last.dst === '0.0.0.0/0' || last.dst === 'any');

  if (!hasExplicitDenyTail) {
    findings.push({ ruleId: 'TAIL', severity: 'MEDIUM', type: 'MISSING_EXPLICIT_DENY_ALL', message: 'Final ACL entry should explicitly deny and log unmatched traffic.' });
  }

  return {
    totalRules: rules.length,
    compliant: findings.filter((f) => f.severity === 'CRITICAL' || f.severity === 'HIGH').length === 0,
    findings
  };
}

const SECRET_PATTERNS = [
  { type: 'PEM_PRIVATE_KEY', severity: 'CRITICAL', regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g },
  { type: 'INLINE_CREDENTIAL', severity: 'HIGH', regex: /\b(?:api_key|apikey|secret|password|token|private_key)\s*[=:]\s*["']?([^\s"']{12,})["']?/gi },
  { type: 'SNMP_COMMUNITY', severity: 'HIGH', regex: /snmp-server\s+community\s+(\S+)/gi },
  { type: 'IPV4_ADDRESS', severity: 'MEDIUM', regex: /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g }
];

/**
 * Scan configuration files or logs for leaked private keys, high-entropy secrets, SNMP strings, and IPv4s.
 * @param {string} content
 */
export function scanConfigForLeaks(content) {
  if (typeof content !== 'string') throw new TypeError('Content must be a string.');
  const findings = [];

  for (const rule of SECRET_PATTERNS) {
    rule.regex.lastIndex = 0;
    let match;
    while ((match = rule.regex.exec(content)) !== null) {
      const candidate = match[1] || match[0];
      if (rule.type === 'INLINE_CREDENTIAL' && shannonEntropy(candidate) < 2.5) {
        continue;
      }
      findings.push({
        type: rule.type,
        severity: rule.severity,
        entropy: rule.type === 'INLINE_CREDENTIAL' ? shannonEntropy(candidate) : null
      });
    }
  }

  return {
    clean: findings.length === 0,
    findingCount: findings.length,
    findings
  };
}

/**
 * Verify a map of file Buffers against expected SHA-256 hex digests using timing-safe comparison.
 * @param {Record<string, string>} expectedSha256Map
 * @param {Record<string, Buffer|Uint8Array|string>} actualFiles
 */
export function verifyIntegrityManifest(expectedSha256Map, actualFiles) {
  const mismatched = [];
  const missing = [];

  for (const [file, expectedHex] of Object.entries(expectedSha256Map)) {
    if (!Object.hasOwn(actualFiles, file)) {
      missing.push(file);
      continue;
    }
    const actualBuf = crypto.createHash('sha256').update(actualFiles[file]).digest();
    const expectedBuf = Buffer.from(expectedHex, 'hex');
    if (actualBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(actualBuf, expectedBuf)) {
      mismatched.push(file);
    }
  }

  return {
    verified: missing.length === 0 && mismatched.length === 0,
    missing,
    mismatched
  };
}


/**
 * Parse an IPv4 CIDR string (e.g. "10.10.0.0/16") into unsigned 32-bit network range.
 * @param {string} cidr
 * @returns {{ network: number, broadcast: number, prefix: number }}
 */
export function parseCidr(cidr) {
  const match = String(cidr).trim().match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/);
  if (!match) {
    throw new Error(`Invalid IPv4 CIDR: ${cidr}`);
  }
  const octets = match.slice(1, 5).map(Number);
  const prefix = Number(match[5]);
  if (octets.some((o) => o < 0 || o > 255) || prefix < 0 || prefix > 32) {
    throw new RangeError(`Out-of-range IPv4 CIDR: ${cidr}`);
  }
  const ip = (((octets[0] << 24) >>> 0) + (octets[1] << 16) + (octets[2] << 8) + octets[3]) >>> 0;
  const mask = prefix === 0 ? 0 : ((0xffffffff << (32 - prefix)) >>> 0);
  const network = (ip & mask) >>> 0;
  const broadcast = (network | (~mask >>> 0)) >>> 0;
  return { network, broadcast, prefix };
}

/**
 * Returns true if parentCidr fully contains childCidr (used for ACL shadowing checks).
 * @param {string} parentCidr
 * @param {string} childCidr
 */
export function cidrContains(parentCidr, childCidr) {
  const parent = parseCidr(parentCidr);
  const child = parseCidr(childCidr);
  return parent.network <= child.network && parent.broadcast >= child.broadcast;
}

/**
 * Parse a Content-Security-Policy header into a normalized directive -> sources map.
 * @param {string} header
 * @returns {Record<string, string[]>}
 */
export function parseCspHeader(header = '') {
  const directives = {};
  for (const part of String(header).split(';')) {
    const tokens = part.trim().split(/\s+/).filter(Boolean);
    if (tokens.length === 0) continue;
    const [name, ...values] = tokens;
    directives[name.toLowerCase()] = values;
  }
  return directives;
}
