// API payload types shared by the report and its presentation helpers.

export type Grade = 'A+' | 'A' | 'B' | 'C' | 'D' | 'E' | 'F' | 'T' | '';
export type Status = 'pass' | 'fail' | 'warn' | 'info' | '';
export type Severity = 'good' | 'warn' | 'bad' | 'info';

export type ProtocolSupport = { name: string; offered: boolean; probe: string };
export type TLSScanStatus = '' | 'complete' | 'partial_blocked';
export type Cipher = {
  protocol: string;
  name: string;
  code: string;
  strength: number;
  aead: boolean;
  pfs: boolean;
  level: Severity;
};
export type Certificate = {
  step: number;
  kind: string;
  cn: string;
  issuer: string;
  not_before: string;
  not_after: string;
  days_left: number;
  key_alg: string;
  /** Public key size in bits. Absent: unknown, or an older report. */
  key_bits?: number;
  /** NIST curve of an ECDSA key, such as "P-256". */
  key_curve?: string;
  sig_alg: string;
  serial: string;
  sha256: string;
  san: string[];
  revocation: string;
};
export type Vuln = {
  id: string;
  title: string;
  cve?: string;
  state: string;
  level: Severity;
  body: string;
};
export type HeaderResult = { present: boolean; value?: string; status: Status };
export type CookieResult = {
  name: string;
  secure: boolean;
  httponly: boolean;
  samesite: string | null;
  status: Status;
};
export type SCTSummary = {
  count: number;
  log_ids: string[];
  unparsed_count: number;
};
export type CertificateSCTs = SCTSummary & {
  present: boolean;
  parse_error: boolean;
};
export type TLSReport = {
  grade: Grade;
  scores: {
    certificate: number;
    protocol_support: number;
    key_exchange: number;
    cipher_strength: number;
    final: number;
  };
  protocols: ProtocolSupport[];
  ciphers: Cipher[];
  cipher_preference?: 'server' | 'client' | '';
  certificate_chain: Certificate[];
  chain_trust: string;
  /** CAs with an ECDSA P-256 key on the chain. Absent or null: not assessed. */
  p256_cas?: string[] | null;
  ocsp_stapling: boolean;
  ocsp_status?: string;
  /** Leaf lists an OCSP URL. Absent: no leaf captured, or an older report. */
  ocsp_responder?: boolean;
  handshake_scts?: SCTSummary;
  certificate_scts?: CertificateSCTs;
  session_resumption?: string;
  post_quantum_kx?: 'supported' | 'not_supported' | '';
  vulnerabilities: Vuln[];
  scan_status?: TLSScanStatus;
};
export type HeadersReport = {
  grade: Grade;
  score: number;
  /** HTTP status of the graded response. Absent: an older report. */
  status_code?: number;
  /** The graded response redirects to another host, which was not followed. */
  off_host_redirect?: boolean;
  core: Record<string, HeaderResult>;
  additional: {
    server?: HeaderResult;
    'set-cookie'?: CookieResult[];
    'access-control-allow-origin'?: HeaderResult;
    'cross-origin-opener-policy'?: HeaderResult;
    'cross-origin-embedder-policy'?: HeaderResult;
    'cross-origin-resource-policy'?: HeaderResult;
  };
  probed_host?: string;
};
export type CustomFinding = {
  id: string;
  title: string;
  status: Status;
  details?: Record<string, unknown>;
};
export type EmailAssessment = {
  status: Status;
  title: string;
  summary: string;
  recommendations: string[];
};
export type SPFAudit = {
  complete: boolean;
  lookup_terms: number;
  lookup_limit_exceeded: boolean;
  queries: string[];
  issues: string[];
  limitations: string[];
};
export type DNSRecord = {
  id: string;
  state: 'observed' | 'absent' | 'invalid' | 'unavailable';
  records: string[];
  warnings: string[];
  assessment?: EmailAssessment;
};
export type EmailReport = {
  domain: string;
  spf: DNSRecord & { all?: string; includes: string[]; redirect?: string; audit?: SPFAudit };
  dmarc: DNSRecord & {
    policy?: 'none' | 'quarantine' | 'reject';
    policy_domain?: string;
    policy_tag?: 'p' | 'sp';
    inherited: boolean;
    testing: boolean;
    queries: string[];
    reporting_state?: 'configured' | 'absent' | 'invalid';
    reporting_uris?: string[];
  };
};
export type ScanResult = {
  id: string;
  host: string;
  port: number;
  resolved_ip: string;
  scanned_at: string;
  duration_ms: number;
  tls?: TLSReport;
  headers?: HeadersReport;
  custom?: CustomFinding[];
  email?: EmailReport;
};
