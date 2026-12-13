/** Advisory, bounded signal detection; this is not a substitute for safe application APIs. */
export type Severity = 'low' | 'medium' | 'high';
export interface Finding { ruleId: string; severity: Severity; }
export interface Inspection { findings: Finding[]; truncated: boolean; malformedEncoding: boolean; }
export interface Rule { id: string; severity: Severity; pattern: RegExp; }

const MAX_INSPECTION_LENGTH = 8192;
const RULES: readonly Rule[] = [
  { id: 'sqli.union_select', severity: 'high', pattern: /\bunion\s+(?:all\s+)?select\b/i },
  { id: 'sqli.boolean_tautology', severity: 'high', pattern: /['"]\s*(?:or|and)\s+(\d+)\s*=\s*\1\b/i },
  { id: 'xss.script_tag', severity: 'high', pattern: /<\s*script(?:\s|>|\/)/i },
  { id: 'xss.event_handler', severity: 'medium', pattern: /<[^>]{0,512}\s+on(?:error|load|click|mouseover)\s*=/i },
  { id: 'path.traversal', severity: 'high', pattern: /(?:^|[\\/])\.\.(?:[\\/]|$)/ },
  { id: 'command.shell_chain', severity: 'medium', pattern: /(?:;|\|\||&&|\|)\s*(?:cat|curl|wget|bash|sh|powershell|cmd)\b/i },
];

/** Inspects a single caller-selected field without retaining or returning its contents. */
export function inspectText(value: string): Inspection {
  if (typeof value !== 'string') throw new TypeError('Expected a string');
  const truncated = value.length > MAX_INSPECTION_LENGTH;
  let normalized = value.slice(0, MAX_INSPECTION_LENGTH);
  let malformedEncoding = false;
  for (let i = 0; i < 2; i++) {
    try {
      const decoded = decodeURIComponent(normalized);
      if (decoded === normalized) break;
      normalized = decoded;
    } catch { malformedEncoding = true; break; }
  }
  const findings = RULES.filter(rule => rule.pattern.test(normalized)).map(rule => ({ruleId: rule.id, severity: rule.severity}));
  return { findings, truncated, malformedEncoding };
}

export interface HeaderFinding { ruleId: string; severity: Severity; }
/** Checks a small set of response header requirements; it does not modify headers. */
export function verifySecurityHeaders(headers: Readonly<Record<string, string | undefined>>, https: boolean): HeaderFinding[] {
  const normalized = new Map(Object.entries(headers).map(([key, value]) => [key.toLowerCase(), value?.trim() ?? '']));
  const findings: HeaderFinding[] = [];
  if (!normalized.get('content-security-policy')) findings.push({ruleId:'headers.csp_missing', severity:'medium'});
  if (normalized.get('x-content-type-options')?.toLowerCase() !== 'nosniff') findings.push({ruleId:'headers.nosniff_missing', severity:'low'});
  if (https && !/^max-age\s*=\s*[1-9]\d*(?:\s*;|\s*$)/i.test(normalized.get('strict-transport-security') || '')) findings.push({ruleId:'headers.hsts_missing', severity:'medium'});
  return findings;
}

export interface UploadResult { accepted: boolean; reasons: string[]; }
/** Validates basic file metadata and magic bytes. This is not malware scanning. */
export function validateUpload(filename: string, mimeType: string, data: Uint8Array, maxBytes: number): UploadResult {
  if (typeof filename !== 'string' || typeof mimeType !== 'string' || !(data instanceof Uint8Array) || !Number.isSafeInteger(maxBytes) || maxBytes < 1) throw new TypeError('Invalid upload input');
  const reasons: string[] = [];
  if (!filename || filename.length > 255 || /[\\/\x00-\x1f\x7f]/.test(filename) || filename === '.' || filename === '..') reasons.push('invalid_filename');
  if (data.length > maxBytes || data.length === 0) reasons.push('invalid_size');
  const formats: Record<string, {mime: string; magic: number[]}> = {
    '.png': {mime:'image/png', magic:[0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a]},
    '.jpg': {mime:'image/jpeg', magic:[0xff,0xd8,0xff]},
    '.jpeg': {mime:'image/jpeg', magic:[0xff,0xd8,0xff]},
    '.pdf': {mime:'application/pdf', magic:[0x25,0x50,0x44,0x46,0x2d]},
  };
  const extension = /\.[a-z0-9]+$/i.exec(filename)?.[0]?.toLowerCase() || '';
  const format = formats[extension];
  if (!format) reasons.push('unsupported_type');
  else {
    if (mimeType.toLowerCase() !== format.mime) reasons.push('mime_mismatch');
    if (data.length < format.magic.length || !format.magic.every((byte, index) => data[index] === byte)) reasons.push('signature_mismatch');
  }
  return { accepted: reasons.length === 0, reasons };
}
