import assert from 'node:assert/strict';
import { test } from 'node:test';
import { deriveHighlights } from '../src/islands/report-highlights.ts';
import { tlsGradeCap } from '../src/islands/report-grade.ts';
import { isP256CA, keyLabel } from '../src/islands/report-keys.ts';
import type { ScanResult, TLSReport, HeadersReport, ProtocolSupport } from '../src/islands/report-types.ts';

function report(parts: Partial<ScanResult>): ScanResult {
  return { id: 'fixture', host: 'example.test', port: 443, resolved_ip: '', scanned_at: '', duration_ms: 0, ...parts };
}
function tls(protocols: ProtocolSupport[], scan_status: TLSReport['scan_status'] = 'complete'): TLSReport {
  return { grade: '', scores: { certificate: 0, protocol_support: 0, key_exchange: 0, cipher_strength: 0, final: 0 }, protocols, scan_status, ciphers: [], certificate_chain: [], chain_trust: '', ocsp_stapling: false, vulnerabilities: [] };
}
function headers(parts: Partial<HeadersReport>): HeadersReport {
  return { grade: '', score: 0, core: {}, additional: {}, ...parts };
}
const complete = ['TLS 1.3', 'TLS 1.2', 'TLS 1.1', 'TLS 1.0', 'SSL 3.0', 'SSL 2.0'].map((name) => ({ name, offered: ['TLS 1.3', 'TLS 1.2'].includes(name), probe: name.startsWith('SSL') ? 'raw_clienthello' : 'stdlib' }));
const legacyPraise = (data: ScanResult) => deriveHighlights(data).some((h) => h.title === 'TLS 1.3 with no legacy fallback');

test('only a complete negative legacy check earns the positive highlight', () => {
  assert.equal(legacyPraise(report({ tls: tls(complete) })), true);
  assert.equal(legacyPraise(report({ tls: tls(complete, 'partial_blocked') })), false);
  for (const name of ['TLS 1.0', 'TLS 1.1', 'SSL 3.0', 'SSL 2.0']) {
    assert.equal(legacyPraise(report({ tls: tls(complete.map((p) => p.name === name ? { ...p, probe: 'aborted' } : p)) })), false);
    assert.equal(legacyPraise(report({ tls: tls(complete.filter((p) => p.name !== name)) })), false);
    assert.equal(legacyPraise(report({ tls: tls(complete.map((p) => p.name === name ? { ...p, offered: true } : p)) })), false);
  }
});

test('header highlights follow backend classifications, including absent XFO covered by CSP', () => {
  const result = deriveHighlights(report({ headers: headers({ core: {
    'strict-transport-security': { present: true, value: 'max-age=20000000; includeSubDomains', status: 'warn' },
    'content-security-policy': { present: true, value: "style-src 'unsafe-inline'; script-src 'self'", status: 'pass' },
    'x-frame-options': { present: false, status: 'pass' },
  }, additional: { 'cross-origin-opener-policy': { present: true, value: 'unsafe-none', status: 'warn' } } }) }));
  assert.equal(result.find((h) => h.title.startsWith('HSTS'))?.level, 'warn');
  assert.equal(result.find((h) => h.title.startsWith('Content-Security'))?.level, 'good');
  assert.equal(result.find((h) => h.title.startsWith('Clickjacking'))?.level, 'good');
  assert.equal(result.find((h) => h.title === 'cross-origin-opener-policy')?.level, 'warn');
});

test('cookie highlights use the backend status for SameSite and non-session cookies', () => {
  const data = report({ headers: headers({ additional: { 'set-cookie': [
    { name: 'theme', secure: true, httponly: false, samesite: 'Lax', status: 'pass' },
    { name: 'session', secure: true, httponly: true, samesite: null, status: 'warn' },
  ] } }) });
  const finding = deriveHighlights(data).find((h) => h.title.includes('cookie'));
  assert.equal(finding?.level, 'warn');
  assert.match(finding?.body ?? '', /session/);
  assert.doesNotMatch(finding?.body ?? '', /theme/);
});

test('HSTS directives do not claim preload-list membership', () => {
  const result = deriveHighlights(report({ headers: headers({ core: {
    'strict-transport-security': { present: true, value: 'max-age=31536000; includeSubDomains; preload', status: 'pass' },
  } }) }));
  assert.equal(result[0].level, 'good');
  assert.doesNotMatch(result[0].title, /preloaded/i);
});

test('incomplete custom responses are shown as not assessed', () => {
  const result = deriveHighlights(report({ custom: [{
    id: 'custom.security_txt', title: 'security.txt', status: 'info',
    details: { note: 'Incomplete response: unexpected EOF', rfc9116_compliant: false },
  }] }));
  assert.equal(result[0].level, 'info');
  assert.match(result[0].title, /not assessed/);
  assert.match(result[0].body, /Incomplete response/);
});

test('an incomplete chain warns without claiming a trust failure', () => {
  const titles = (chain_trust: string) => deriveHighlights(report({ tls: { ...tls(complete), chain_trust } })).map((h) => [h.title, h.level]);
  assert.deepEqual(titles('incomplete').filter(([t]) => t.startsWith('Certificate')), [['Certificate chain is incomplete', 'warn']]);
  assert.deepEqual(titles('untrusted').filter(([t]) => t.startsWith('Certificate')), [['Certificate chain does not validate', 'bad']]);
});

test('OCSP highlights depend on whether the leaf lists an OCSP responder', () => {
  const ocsp = (parts: Partial<TLSReport>) => deriveHighlights(report({ tls: { ...tls(complete), ...parts } }))
    .filter((h) => /OCSP/.test(h.title));

  const noURL = ocsp({ ocsp_responder: false });
  assert.deepEqual(noURL.map((h) => [h.title, h.level]), [['No OCSP responder in certificate', 'info']]);
  assert.equal(noURL[0].body, 'The certificate lists no OCSP URL, so OCSP stapling does not apply.');

  const notStapled = ocsp({ ocsp_responder: true });
  assert.deepEqual(notStapled.map((h) => [h.title, h.level]), [['OCSP stapling not observed', 'info']]);
  assert.match(notStapled[0].body, /Clients that check OCSP must query the CA themselves/);
  assert.doesNotMatch(notStapled[0].body, /fall back/);

  assert.deepEqual(ocsp({}), [], 'unknown responder (no leaf or older report) adds no OCSP highlight');
  assert.deepEqual(ocsp({ ocsp_stapling: true, ocsp_status: 'good', ocsp_responder: true }).map((h) => h.level), ['good']);
  assert.deepEqual(ocsp({ ocsp_stapling: true, ocsp_status: 'responder_error', ocsp_responder: true }), []);
  assert.equal(deriveHighlights(report({ tls: tls(complete) })).some((h) => h.title === 'OCSP stapling not enabled'), false);
});

test('a P-256 CA warns before the distrust date and is blocking once the backend caps at T', () => {
  const before = { ...tls(complete), chain_trust: 'trusted', p256_cas: ['WE1'] };
  const warn = deriveHighlights(report({ tls: before })).find((h) => h.title.includes('distrust'));
  assert.equal(warn?.level, 'warn');
  assert.match(warn?.body ?? '', /WE1 uses an ECDSA P-256 key/);
  const after = deriveHighlights(report({ tls: { ...before, grade: 'T' } })).find((h) => h.title.includes('distrust'));
  assert.equal(after?.title, 'Browsers distrust this certificate chain');
  assert.equal(after?.level, 'bad');
  assert.equal(tlsGradeCap({ ...before, grade: 'T', scores: { ...before.scores, final: 96 } }), 'Capped at T · Browsers distrust a P-256 CA in the chain');
  for (const p256_cas of [[], null, undefined]) {
    assert.equal(deriveHighlights(report({ tls: { ...before, p256_cas } })).some((h) => h.title.includes('distrust')), false);
  }
});

test('post-quantum key exchange is praised when supported and noted when not', () => {
  const base = { ...tls(complete), ciphers: [{ protocol: 'TLS 1.3', name: 'TLS_AES_128_GCM_SHA256', code: '0x1301', strength: 128, aead: true, pfs: true, level: 'good' as const }] };
  const find = (post_quantum_kx: TLSReport['post_quantum_kx']) => deriveHighlights(report({ tls: { ...base, post_quantum_kx } })).find((h) => /post-quantum/i.test(h.title));
  assert.equal(find('supported')?.level, 'good');
  assert.equal(find('not_supported')?.level, 'info');
  assert.equal(find(''), undefined);
});

test('key labels name the curve or RSA size and fall back for older reports', () => {
  const cert = { step: 2, kind: 'Intermediate', cn: 'WE1', issuer: 'GTS Root R4', not_before: '', not_after: '', days_left: 100, key_alg: 'ECDSA', sig_alg: '', serial: '', sha256: '', san: [], revocation: '' };
  assert.equal(keyLabel({ ...cert, key_curve: 'P-256', key_bits: 256 }), 'ECDSA P-256');
  assert.equal(keyLabel({ ...cert, key_alg: 'RSA', key_bits: 2048 }), 'RSA 2048');
  assert.equal(keyLabel(cert), 'ECDSA');
  assert.equal(isP256CA({ ...cert, key_curve: 'P-256' }), true);
  assert.equal(isP256CA({ ...cert, kind: 'Leaf', key_curve: 'P-256' }), false);
});
