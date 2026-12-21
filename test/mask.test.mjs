// mask.mjs engine. The Masker gets an explicit key, so nothing here touches a vault.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { Masker, describeReport, validateMask } from '../mask.mjs';

const KEY = 'test-key-0123456789';
const masker = new Masker({ key: KEY });
const rowOf = (pairs) => Object.fromEntries(pairs);

test('sensitive columns become keyed tokens that keep equality across formatting', () => {
  const { rows, report } = masker.maskRows([
    rowOf([['Email', 'Jane.Doe@Example.com'], ['MobilePhone', '+61 412 345 678'], ['FirstName', 'Jane'], ['Address', '1 George St'], ['VIN', 'LGXCE4CB0P0000001'], ['DateOfBirth', new Date('1990-05-01T00:00:00Z')]]),
    rowOf([['Email', ' jane.doe@example.com '], ['MobilePhone', '0412345678'], ['FirstName', 'JANE '], ['Address', null], ['VIN', ''], ['DateOfBirth', null]]),
  ]);
  const [a, b] = rows;
  assert.match(a.Email, /^EMAIL_[0-9a-f]{16}$/);
  assert.equal(a.Email, b.Email);
  assert.equal(a.MobilePhone, b.MobilePhone);
  assert.equal(a.FirstName, b.FirstName);
  assert.match(a.Address, /^ADDR_/);
  assert.equal(b.Address, null);
  assert.match(a.VIN, /^VIN_/);
  assert.equal(b.VIN, '');
  assert.match(a.DateOfBirth, /^DOB_/);
  assert.deepEqual(report.columns, { Email: 'email', MobilePhone: 'phone', FirstName: 'name', Address: 'address', VIN: 'vin', DateOfBirth: 'dob' });
  assert.match(describeReport(report), /^Masked columns Email=EMAIL, .*Equal input gives an equal token/);
});

test('tokens depend on the key', () => {
  assert.notEqual(new Masker({ key: 'another-key-987654321' }).token('email', 'a@b.com'), masker.token('email', 'a@b.com'));
});

test('keys, flags, metadata and catalog names pass through', () => {
  const input = rowOf([['CustomerId', 42], ['EmailVerified', true], ['EmailTypeId', 3], ['AddressId', 7], ['PhoneType', 'Mobile'], ['IsEmailOptIn', false], ['name', 'usp_GetCustomer'], ['ProductName', 'Atto 3'], ['DealerCode', 'D001']]);
  const { rows, report } = masker.maskRows([input]);
  assert.deepEqual(rows[0], input);
  assert.deepEqual(report.columns, {});
});

test('free text loses emails, phones and Luhn-valid card numbers, nothing else', () => {
  const { rows, report } = masker.maskRows([rowOf([
    ['Notes', 'Call 0412 345 678 or +84 912 345 678, mail jane@x.com.au, card 4111 1111 1111 1111'],
    ['Reference', 'INV 4111111111111112 / 2026-12-16'],
    ['CustomerID', '0412345678'],
  ])]);
  const row = rows[0];
  assert.doesNotMatch(row.Notes, /\d{3} \d{3}|jane@|4111/);
  assert.equal(row.Notes.match(/PHONE_[0-9a-f]{16}/g).length, 2);
  assert.ok(row.Notes.includes(masker.token('email', 'JANE@x.com.au')));
  assert.match(row.Notes, /card CARD_[0-9a-f]{16}$/);
  assert.equal(report.valueHits, 4);
  assert.equal(row.Reference, 'INV 4111111111111112 / 2026-12-16');
  assert.equal(row.CustomerID, '0412345678');
});

test('secrets are redacted whatever their type; array cells are masked per element', () => {
  const { rows } = masker.maskRows([rowOf([['PasswordHash', Buffer.from('abc')], ['ApiKey', 'k-123'], ['Email', ['a@b.com', null]]])]);
  assert.equal(rows[0].PasswordHash, '[REDACTED]');
  assert.equal(rows[0].ApiKey, '[REDACTED]');
  assert.match(rows[0].Email[0], /^EMAIL_/);
  assert.equal(rows[0].Email[1], null);
});

test('values quoted in SQL error text are masked', () => {
  const out = masker.maskText("Violation of UNIQUE KEY constraint 'UQ_Email'. The duplicate key value is (jane@x.com).");
  assert.match(out, /^Violation of UNIQUE KEY constraint 'UQ_Email'\. The duplicate key value is \(EMAIL_[0-9a-f]{16}\)\.$/);
});

test('configured words: columns become PII, keep wins over every rule, patterns run last', () => {
  const m = new Masker({ key: KEY, columns: ['ho_ten'], keep: ['contactemail'], patterns: [{ regex: 'WC-\\d+', replace: 'WC-#' }] });
  const { rows } = m.maskRows([rowOf([['Ho_Ten', 'Nguyễn Văn A'], ['ContactEmail', 'ops@dealer.com'], ['Note', 'see WC-1085']])]);
  assert.match(rows[0].Ho_Ten, /^PII_/);
  assert.equal(rows[0].ContactEmail, 'ops@dealer.com');
  assert.equal(rows[0].Note, 'see WC-#');
});

test('generic data: JSON keys, JSON inside strings, markdown and CSV tables use the same tokens', () => {
  const email = masker.token('email', 'jane@x.com');
  const out = masker.maskData({
    content: [
      { type: 'text', text: JSON.stringify({ rows: [{ Email: 'jane@x.com', CustomerId: 7 }] }) },
      { type: 'text', text: '| Email | Status |\n|---|---|\n| jane@x.com | Active |' },
      { type: 'text', text: 'FirstName,Email\nJane,"jane@x.com"' },
    ],
    meta: { customerName: 'Jane Doe', ownerId: '0412345678' },
  });
  assert.equal(JSON.parse(out.content[0].text).rows[0].Email, email);
  assert.equal(JSON.parse(out.content[0].text).rows[0].CustomerId, 7);
  assert.equal(out.content[1].text, `| Email | Status |\n|---|---|\n| ${email} | Active |`);
  assert.equal(out.content[2].text, `FirstName,Email\n${masker.token('name', 'Jane')},"${email}"`);
  assert.match(out.meta.customerName, /^NAME_/);
  assert.equal(out.meta.ownerId, '0412345678'); // keys are never scanned
});

test('masking twice changes nothing: tokens and [REDACTED] stay', () => {
  const once = masker.maskData({ rows: [{ Email: 'jane@x.com', Password: 'x', Notes: 'call 0412 345 678' }] });
  assert.deepEqual(masker.maskData(once), once);
  const { rows } = masker.maskRows(once.rows);
  assert.deepEqual(rows, once.rows);
});

test('validateMask accepts the config shape and rejects bad rules', () => {
  validateMask({ enabled: true, columns: ['sdt'], keep: [], patterns: [{ name: 'x', regex: 'a+', replace: '*' }] });
  validateMask({ enabled: false, patterns: [] });
  validateMask({ enabled: true, strict: true, patterns: [] });
  assert.throws(() => validateMask({ enabled: true, strict: 'yes', patterns: [] }), /mask.strict/);
  assert.throws(() => validateMask({ enabled: true, patterns: [{ name: 'bad', regex: '(', replace: '' }] }), /Invalid regular expression/);
  assert.throws(() => validateMask({ enabled: true, keep: [''], patterns: [] }), /mask.keep/);
});

test('unsafe regex patterns are rejected before they can stall a proxy', () => {
  const bad = ['(a+)+$', '(?:a*)*b', '((ab)+)+', '(a)\\1', '(?<x>a)\\k<x>', 'a'.repeat(201)];
  for (const regex of bad) assert.throws(() => validateMask({ enabled: true, patterns: [{ name: 'x', regex, replace: '' }] }), /mask pattern|unsafe mask pattern/, regex);
  assert.throws(() => new Masker({ key: KEY, patterns: [{ regex: '(a+)+$', replace: '' }] }), /unsafe mask pattern/);
  // Ordinary bounded patterns still compile.
  validateMask({ enabled: true, patterns: [{ regex: '[A-Z]{2,4}-\\d+?', replace: '#' }] });
  new Masker({ key: KEY, patterns: [{ regex: 'WC-(\\d+)', replace: 'WC-#' }] });
});

test('nested objects and arrays inherit the parent key kind', () => {
  const out = masker.maskData({
    customer_name: { first: 'Jane', last: 'Doe' },
    Email: ['jane@x.com', { backup: 'other@x.com' }],
    CustomerId: { value: 7 },
  });
  assert.equal(out.customer_name.first, masker.token('name', 'Jane'));
  assert.equal(out.customer_name.last, masker.token('name', 'Doe'));
  assert.equal(out.Email[0], masker.token('email', 'jane@x.com'));
  assert.equal(out.Email[1].backup, masker.token('email', 'other@x.com'));
  assert.equal(out.CustomerId.value, 7, 'ID columns are still excluded');
});

test('rows with sparse or alias columns: union of keys and strict PII mode', () => {
  const sparse = masker.maskRows([
    { Email: 'a@x.com' },
    { Phone: '0412345678', Email: 'b@x.com' },
  ]);
  assert.equal(sparse.rows[0].Email, masker.token('email', 'a@x.com'));
  assert.equal(sparse.rows[1].Phone, masker.token('phone', '0412345678'));
  assert.deepEqual(sparse.report.columns, { Email: 'email', Phone: 'phone' });
  assert.equal('Phone' in sparse.rows[0], false);

  const strict = new Masker({ key: KEY, strict: true });
  const r = strict.maskRows([{ x: 'Jane Doe', Notes: 'call me', Status: 'ok', CustomerId: 5, IsEmailOptIn: true }]);
  assert.match(r.rows[0].x, /^PII_[0-9a-f]{16}$/);
  assert.match(r.rows[0].Notes, /^PII_[0-9a-f]{16}$/);
  assert.equal(r.rows[0].Status, 'ok');
  assert.equal(r.rows[0].CustomerId, 5);
  assert.equal(r.rows[0].IsEmailOptIn, true);
  assert.deepEqual(r.report.unknown, ['x', 'Notes']);
  assert.match(describeReport(r.report), /Notes=PII/);
});

test('new tokens are 64-bit and old 10-hex tokens still pass through', () => {
  const old = 'EMAIL_1a2b3c4d5e';
  const fresh = 'EMAIL_' + 'abcdef0123456789';
  const { rows } = masker.maskRows([{ Email: old }, { Email: fresh }, { Email: 'jane@x.com' }]);
  assert.equal(rows[0].Email, old);
  assert.equal(rows[1].Email, fresh);
  assert.match(rows[2].Email, /^EMAIL_[0-9a-f]{16}$/);
  assert.notEqual(rows[2].Email, fresh);
});

test('SECRET_RE covers URLs, DSNs, cookies, sessions and certificates without catching TLS toggles', async () => {
  const { SECRET_RE } = await import('../lib.mjs');
  for (const k of ['API_URL', 'SERVICE_URI', 'ODBC_DSN', 'HTTP_COOKIE', 'SESSION', 'DB_CERT_PEM', 'CLIENT_CERTIFICATE', 'DATABASE_URL']) assert.ok(SECRET_RE.test(k), k);
  for (const k of ['DB_TRUST_SERVER_CERTIFICATE', 'MSSQL_TRUST_SERVER_CERTIFICATE', 'DB_ENCRYPT', 'CONNECT_TIMEOUT', 'SESSION_TIMEOUT', 'SESSION_TTL', 'JIRA_PROJECT_KEYS', 'REGION', 'CONCERT_ID']) assert.equal(SECRET_RE.test(k), false, k);
});
