// Certificate key labels and the browsers' P-256 CA distrust, shared by the
// report and its highlights.

import type { Certificate, TLSReport } from './report-types.ts';

/** "ECDSA P-256", "RSA 2048" or the bare algorithm for older reports. */
export function keyLabel(c: Certificate): string {
  if (c.key_curve) return `${c.key_alg} ${c.key_curve}`;
  if (c.key_bits && c.key_alg === 'RSA') return `RSA ${c.key_bits}`;
  return c.key_alg;
}

/** A CA certificate (not the leaf) with an ECDSA P-256 key. */
export function isP256CA(c: Certificate): boolean {
  return c.kind !== 'Leaf' && c.key_curve === 'P-256';
}

/**
 * Whether the backend applied the browsers' distrust (15 March 2027) to this
 * grade: a T grade on a chain that otherwise validates can only come from
 * the P-256 floor in internal/scoring/tls.go.
 */
export function browsersDistrust(tls?: TLSReport): boolean {
  return (
    !!tls?.p256_cas?.length &&
    tls.grade === 'T' &&
    ['trusted', 'incomplete'].includes(tls.chain_trust)
  );
}
