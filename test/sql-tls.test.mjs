// SQL Server transport defaults: TLS encryption on and server certificates verified unless explicitly trusted.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { connectionConfig } from '../servers/sql-server/database.mjs';

test('SQL Server verifies server certificates and encrypts by default', () => {
  const prev = { ...process.env };
  try {
    process.env.DB_SERVER = 'db.example';
    delete process.env.DB_TRUST_SERVER_CERTIFICATE;
    delete process.env.DB_ENCRYPT;
    let c = connectionConfig();
    assert.equal(c.options.encrypt, true);
    assert.equal(c.options.trustServerCertificate, false, 'self-signed or MITM certificates are refused by default');

    process.env.DB_TRUST_SERVER_CERTIFICATE = 'true';
    c = connectionConfig();
    assert.equal(c.options.trustServerCertificate, true, 'explicit opt-in still works');

    process.env.DB_TRUST_SERVER_CERTIFICATE = 'false';
    c = connectionConfig();
    assert.equal(c.options.trustServerCertificate, false);

    process.env.DB_ENCRYPT = 'false';
    c = connectionConfig();
    assert.equal(c.options.encrypt, false);
  } finally {
    for (const k of ['DB_SERVER', 'DB_TRUST_SERVER_CERTIFICATE', 'DB_ENCRYPT']) {
      if (prev[k] === undefined) delete process.env[k];
      else process.env[k] = prev[k];
    }
  }
});
