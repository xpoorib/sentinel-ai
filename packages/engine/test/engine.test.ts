import { test } from 'node:test';
import assert from 'node:assert/strict';
import { inspectText } from '../src/index.js';
const ids = (input: string) => inspectText(input).findings.map(f => f.ruleId);

test('detects common bounded injection and traversal signals', () => {
  assert.ok(ids("1 UNION ALL SELECT password FROM users").includes('sqli.union_select'));
  assert.ok(ids("' OR 1=1").includes('sqli.boolean_tautology'));
  assert.ok(ids('<ScRiPt>alert(1)</script>').includes('xss.script_tag'));
  assert.ok(ids('<img src=x onerror=alert(1)>').includes('xss.event_handler'));
  assert.ok(ids('%252e%252e%252fsecret').includes('path.traversal'));
  assert.ok(ids('safe; curl example').includes('command.shell_chain'));
});

test('normal text stays clear and input contents are not returned', () => {
  for (const value of ['hello world', 'A union of two teams', 'script writing', 'version 1.2.3', 'normal/path', 'food && beverages', "' OR 1=2"]) {
    assert.deepEqual(ids(value), [], value);
  }
  assert.ok(!JSON.stringify(inspectText('<script>secret</script>')).includes('secret'));
});

test('reports inspection limits and malformed encodings explicitly', () => {
  assert.equal(inspectText('x'.repeat(8193)).truncated, true);
  assert.equal(inspectText('%zz').malformedEncoding, true);
  assert.throws(() => inspectText(null as unknown as string), TypeError);
});

test('upload validation checks extension, MIME, magic, size and filename', async () => {
  const {validateUpload} = await import('../src/index.js');
  const png = Uint8Array.from([0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a]);
  assert.deepEqual(validateUpload('image.png','image/png',png,100), {accepted:true,reasons:[]});
  assert.ok(validateUpload('../image.png','image/png',png,100).reasons.includes('invalid_filename'));
  assert.ok(validateUpload('image.png','text/plain',png,100).reasons.includes('mime_mismatch'));
  assert.ok(validateUpload('image.jpg','image/jpeg',png,100).reasons.includes('signature_mismatch'));
  assert.ok(validateUpload('image.png','image/png',png,4).reasons.includes('invalid_size'));
  assert.ok(validateUpload('shell.php','application/pdf',png,100).reasons.includes('unsupported_type'));
});

test('security header verification handles case and HTTPS independently', async () => {
  const {verifySecurityHeaders} = await import('../src/index.js');
  const secure = {'Content-Security-Policy':"default-src 'self'", 'X-Content-Type-Options':'nosniff', 'Strict-Transport-Security':'max-age=31536000; includeSubDomains'};
  assert.deepEqual(verifySecurityHeaders(secure, true), []);
  assert.deepEqual(verifySecurityHeaders({}, false).map(f => f.ruleId), ['headers.csp_missing','headers.nosniff_missing']);
  assert.ok(verifySecurityHeaders({'strict-transport-security':'max-age=0'}, true).some(f => f.ruleId === 'headers.hsts_missing'));
});
