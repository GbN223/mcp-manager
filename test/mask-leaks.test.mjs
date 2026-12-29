// Canary cases for leaks found by testing: column names, strict JSON rows, XQuery references.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { COLUMN_EXAMPLES, Masker } from '../mask.mjs';

const KEY = 'test-key-0123456789';
const masker = new Masker({ key: KEY });

test('an unticked column is not masked by its exact name; values are still scanned, secrets stay', () => {
  for (const strict of [false, true]) {
    const m = new Masker({ key: KEY, strict, unmask: ['emailsubject', 'BusinessName', 'Password'] });
    const [row] = m.maskRows([{ EmailSubject: 'Hello', BusinessName: 'Canary Pty', Email: 'a@x.com', Password: 'p', CustomerEmailSubject: 'Hi' }]).rows;
    assert.equal(row.EmailSubject, 'Hello');
    assert.equal(row.BusinessName, 'Canary Pty');
    assert.match(row.Email, /^EMAIL_/);
    assert.match(row.CustomerEmailSubject, /^EMAIL_/, 'whole names only');
    assert.equal(row.Password, '[REDACTED]');
    assert.match(m.maskRows([{ EmailSubject: 'mail a@x.com' }]).rows[0].EmailSubject, /^mail EMAIL_/);
    assert.match(m.forSql('SELECT CCCD AS EmailSubject FROM t').maskRows([{ EmailSubject: '1' }]).rows[0].EmailSubject, /^IDNO_/);
  }
});

test('technical names that merely contain ssn, email or phone are not masked; the real ones still are', () => {
  const m = new Masker({ key: KEY });
  for (const c of ['BusinessName', 'businessname', 'BussinessNo', 'CustomerSurnameOrBusinessName', 'ClassName', 'ProcessNumber',
    'EmailEnable', 'EmailConfirmed', 'EmailTemplateUrl', 'MicrophoneGain', 'HeadphoneType', 'PhoneModel', 'MobilePlatform']) {
    assert.equal(m.classify(c), c === 'CustomerSurnameOrBusinessName' ? 'name' : null, c);
  }
  const kinds = {
    address: ['AddressNo'],
    idno: ['SSN', 'ssn', 'CustSSN', 'EmployeeSSN', 'SSNNo', 'SSN_Number', 'custssn', 'SocialSecurityNumber'],
    email: ['Email', 'EmailAddress', 'EmailSubject', 'EmailBody', 'EmailDomain', 'ConfirmedEmail', 'NotificationEmail'],
    phone: ['Phone', 'PhoneNumber', 'CustPhone', 'SmartPhone', 'MobilePhone', 'Mobile', 'MobileNo'],
  };
  for (const [kind, columns] of Object.entries(kinds)) for (const c of columns) assert.equal(m.classify(c), kind, c);
});

test('the length of a stored column comes back as it is; its characters and derived lengths do not', () => {
  const m = new Masker({ key: KEY });
  const run = (sql, row) => m.forSql(sql).maskRows([row]).rows[0];
  assert.deepEqual(run('SELECT LEN(c.Phone) AS n, DATALENGTH(Email) d FROM c', { n: 10, d: 14 }), { n: 10, d: 14 });
  for (const sql of [
    'SELECT LEFT(Phone, LEN(Phone)) AS n FROM c',
    'SELECT LEN(Phone) + Phone AS n FROM c',
    "SELECT LEN(REPLICATE('a', Phone)) AS n FROM c",
    "SELECT LEN(x) AS n FROM (SELECT REPLICATE('a', Phone) AS x FROM c) s",
    "DECLARE @v varchar(max) = (SELECT REPLICATE('a', Phone) FROM c); SELECT LEN(@v) AS n",
    'SELECT dbo.len(Phone) AS n FROM c',
  ]) assert.match(run(sql, { n: '0900000000' }).n, /^PHONE_/, sql);
  assert.equal(run('SELECT LEN(Password) AS n FROM c', { n: 8 }).n, '[REDACTED]');
});

test('every example column the dashboard lists is masked as the kind it is listed under', () => {
  for (const [kind, columns] of Object.entries(COLUMN_EXAMPLES)) for (const c of columns) assert.equal(masker.columnPlan(c), kind, c);
});

test('column names that used to pass through are masked; metadata stays', () => {
  const kinds = {
    bank: ['BankAccount', 'bank_account', 'CustBankAccount', 'SoTK'],
    address: ['Postcode', 'PostCode', 'PostalCode', 'ZipCode', 'CustPostcode', 'Suburb'],
    name: ['CustName', 'ClientName', 'MemberName'],
    phone: ['Mob', 'MobNo'],
    idno: ['TFNNo', 'TFN_ID', 'IRD', 'IRDNo', 'NHI', 'Medicare_ID', 'MedicareID'],
  };
  for (const [kind, columns] of Object.entries(kinds)) for (const c of columns) assert.equal(masker.classify(c), kind, c);
  for (const c of ['RowCount', 'StatusCode', 'TaxCode', 'CountryCode', 'SuburbId', 'MobType', 'BankAccountType', 'AccountId']) assert.equal(masker.classify(c), null, c);
});

test('strict covers rows of a JSON result, not the MCP envelope or result bookkeeping', () => {
  const strict = new Masker({ key: KEY, strict: true });
  const row = { Info: 'Canary Person', Status: 'ok', CustomerId: 5 };
  for (const payload of [{ columns: ['Info'], totalCount: 1, rows: [row] }, [row]]) {
    const out = strict.maskData({ content: [{ type: 'text', text: JSON.stringify(payload) }] });
    assert.equal(out.content[0].type, 'text');
    const parsed = JSON.parse(out.content[0].text);
    const [masked] = parsed.rows ?? parsed;
    assert.match(masked.Info, /^PII_/);
    assert.equal(masked.Status, 'ok');
    assert.equal(masked.CustomerId, 5);
    if (parsed.rows) assert.deepEqual([parsed.columns, parsed.totalCount], [['Info'], 1]);
  }
  assert.match(strict.maskData({ structuredContent: { recordsets: [[row]] } }).structuredContent.recordsets[0][0].Info, /^PII_/);
  assert.equal(masker.maskData({ rows: [row] }).rows[0].Info, 'Canary Person', 'non-strict is unchanged');
  const wrapped = strict.maskData({ recordsets: [{ columns: [{ name: 'Info' }], rows: [row] }] }).recordsets[0];
  assert.deepEqual(wrapped.columns, [{ name: 'Info' }]);
  assert.match(wrapped.rows[0].Info, /^PII_/);
  assert.equal(wrapped.rows[0].Status, 'ok');
  assert.match(strict.maskData({ table: 't', rows: 1, data: [row] }).data[0].Info, /^PII_/);
});

test('a column read through XQuery sql:column / sql:variable keeps its kind', () => {
  const b64 = `.value('xs:base64Binary(sql:column("b"))','varchar(200)')`;
  const cases = [
    [`SELECT CAST(N'' AS xml)${b64} AS z FROM (SELECT CONVERT(varbinary(100), Email) AS b FROM t) s`, 'z'],
    [`SELECT X.query('<r>{sql:column("c.Email")}</r>') AS z FROM c`, 'z'],
    [`SELECT X.query('<r>{sql:column("[c].[Email]")}</r>') AS z FROM c`, 'z'],
    [`DECLARE @e nvarchar(100); SELECT @e = Email FROM t; SELECT X.query('<r>{sql:variable("@e")}</r>') AS z FROM c`, 'z'],
    [`SELECT X.query('<r>{sql:column((: a (: nested :) :) c.Email)}</r>') AS z FROM c`, 'z'],
    [`DECLARE @e nvarchar(100); SET @e = (SELECT Email FROM t); SELECT X.query('<r>{sql:variable("@e")}</r>') AS z FROM c`, 'z'],
    [`DECLARE @e nvarchar(100) = (SELECT TOP 1 Email FROM t), @f int; SELECT X.query('<r>{sql:variable("@e")}</r>') AS z FROM c`, 'z'],
    [`DECLARE @a nvarchar(max), @b nvarchar(max) SET @a = (SELECT Email FROM t) SET @b = CONCAT('x', @a) SELECT @b AS z`, 'z'],
  ];
  for (const [sql, alias] of cases) assert.equal(masker.forSql(sql).classify(alias), 'email', sql);
  assert.equal(masker.forSql(`SELECT X.query('<r>{sql:column("OrderNo")}</r>') AS z FROM c`).classify('z'), null);
});
