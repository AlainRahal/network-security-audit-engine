#!/usr/bin/env node
import fs from 'node:fs';
import {
  auditFirewallAclRules,
  auditSecurityHeaders,
  scanConfigForLeaks
} from './audit.js';

const [, , command, target] = process.argv;

function usage() {
  console.log(`network-security-audit-engine by Alain Rahal (https://alainrahal.github.io/)

Usage:
  node src/cli.js scan-leaks <file>
  node src/cli.js audit-acl <rules.json>
  node src/cli.js demo-headers`);
}

try {
  if (command === 'scan-leaks' && target) {
    const content = fs.readFileSync(target, 'utf8');
    console.log(JSON.stringify(scanConfigForLeaks(content), null, 2));
  } else if (command === 'audit-acl' && target) {
    const rules = JSON.parse(fs.readFileSync(target, 'utf8'));
    console.log(JSON.stringify(auditFirewallAclRules(rules), null, 2));
  } else if (command === 'demo-headers') {
    console.log(JSON.stringify(auditSecurityHeaders({
      'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'self'; form-action 'none';",
      'Strict-Transport-Security': 'max-age=63072000; includeSubDomains; preload',
      'Referrer-Policy': 'strict-origin-when-cross-origin',
      'X-Content-Type-Options': 'nosniff',
      'Permissions-Policy': 'geolocation=(), camera=(), microphone=()'
    }), null, 2));
  } else {
    usage();
    process.exit(command ? 1 : 0);
  }
} catch (err) {
  console.error('Error:', err.message);
  process.exit(1);
}
