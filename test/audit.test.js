import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  auditFirewallAclRules,
  auditSecurityHeaders,
  cidrContains,
  parseCidr,
  parseCspHeader,
  scanConfigForLeaks,
  shannonEntropy,
  verifyIntegrityManifest
} from '../src/audit.js';

test('auditSecurityHeaders scores strict CSP + HSTS + Referrer as 100 (A+) and flags unsafe-inline', () => {
  const strict = auditSecurityHeaders({
    'Content-Security-Policy': "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self';",
    'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'X-Content-Type-Options': 'nosniff',
    'Permissions-Policy': 'geolocation=()'
  });
  assert.equal(strict.score, 100);
  assert.equal(strict.grade, 'A+');
  assert.equal(strict.findings.length, 0);

  const weak = auditSecurityHeaders({
    'Content-Security-Policy': "default-src *; script-src 'unsafe-inline'"
  });
  assert.ok(weak.score < 50);
  assert.equal(weak.grade, 'F');
  assert.ok(weak.findings.some((f) => f.severity === 'HIGH'));
});

test('auditFirewallAclRules catches any/any rules, exposed telnet, rule shadowing, and missing deny tail', () => {
  const audit = auditFirewallAclRules([
    { id: 'R1', action: 'deny', src: '0.0.0.0/0', dst: '0.0.0.0/0', port: 23 },
    { id: 'R2', action: 'allow', src: '10.10.0.0/16', dst: '10.20.0.0/16', port: 23 },
    { id: 'R3', action: 'allow', src: '0.0.0.0/0', dst: '0.0.0.0/0', port: 'any' }
  ]);

  assert.equal(audit.compliant, false);
  assert.ok(audit.findings.some((f) => f.type === 'SHADOWED_RULE' && f.ruleId === 'R2'));
  assert.ok(audit.findings.some((f) => f.type === 'OVERPERMISSIVE_ANY_ANY' && f.ruleId === 'R3'));
  assert.ok(audit.findings.some((f) => f.type === 'MISSING_EXPLICIT_DENY_ALL'));
});

test('scanConfigForLeaks flags PEM keys, high-entropy tokens, SNMP communities, and IPv4s', () => {
  const dirty = [
    '-----BEGIN OPENSSH PRIVATE KEY-----',
    'api_key = "Xy9#kLmN82pQrStUvWxYz123456"',
    'snmp-server community ProdReadOnly99 RO',
    'neighbor 192.168.100.14 remote-as 65001'
  ].join('\n');

  const scan = scanConfigForLeaks(dirty);
  assert.equal(scan.clean, false);
  assert.equal(scan.findingCount, 4);
  assert.ok(shannonEntropy('Xy9#kLmN82pQrStUvWxYz123456') > 4.0);
});

test('verifyIntegrityManifest passes authentic files and rejects modified payloads', () => {
  const sample = Buffer.from('console.log("hardened");');
  const expected = {
    'app.js': crypto.createHash('sha256').update(sample).digest('hex')
  };

  assert.deepEqual(verifyIntegrityManifest(expected, { 'app.js': sample }), {
    verified: true,
    missing: [],
    mismatched: []
  });

  const tampered = verifyIntegrityManifest(expected, { 'app.js': Buffer.from('console.log("tampered");') });
  assert.equal(tampered.verified, false);
  assert.deepEqual(tampered.mismatched, ['app.js']);
});

test('parseCidr and cidrContains evaluate 32-bit IPv4 subnet containment and reject invalid CIDRs', () => {
  assert.equal(cidrContains('10.0.0.0/8', '10.24.8.0/24'), true);
  assert.equal(cidrContains('10.24.8.0/24', '10.24.9.0/24'), false);
  assert.equal(cidrContains('0.0.0.0/0', '192.168.1.0/24'), true);
  assert.throws(() => parseCidr('999.1.1.1/24'), /Out-of-range/);
});

test('parseCspHeader parses semicolon-delimited CSP directives into structured lists', () => {
  const map = parseCspHeader("default-src 'self'; script-src 'self'; connect-src 'none';");
  assert.deepEqual(map['default-src'], ["'self'"]);
  assert.deepEqual(map['connect-src'], ["'none'"]);
});
