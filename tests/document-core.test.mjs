import test from 'node:test';
import assert from 'node:assert/strict';
import { createCipheriv, randomBytes } from 'node:crypto';
import { MAX_AGE_MS, validGrant, fileAllowed, isAdmin, decryptDocument } from '../netlify/functions/document-core.mjs';

test('A grant expires after exactly 14 days while other grants remain valid', () => {
  const first = { role: 'teamleitung', createdAt: 1000, expiresAt: 1000 + MAX_AGE_MS };
  const second = { role: 'einrichtungsleitung', createdAt: 2000, expiresAt: 2000 + MAX_AGE_MS };
  assert.equal(validGrant(first, first.expiresAt - 1), true);
  assert.equal(validGrant(first, first.expiresAt), false);
  assert.equal(validGrant(second, first.expiresAt), true);
});

test('Document access follows the selected position', () => {
  assert.equal(fileAllowed('teamleitung', 'arbeitszeugnis'), false);
  assert.equal(fileAllowed('teamleitung', 'basis'), true);
  assert.equal(fileAllowed('pflegedienstleitung', 'vertiefung'), false);
  assert.equal(fileAllowed('einrichtungsleitung', 'vertiefung'), true);
  assert.equal(fileAllowed('einrichtungsleitung', '../secret'), false);
});

test('Admin secret is checked and encrypted files require the server key', () => {
  assert.equal(isAdmin('wrong', 'correct'), false);
  assert.equal(isAdmin('correct', 'correct'), true);
  const key = randomBytes(32);
  const nonce = randomBytes(12);
  const input = Buffer.from('%PDF-1.7\n' + 'x'.repeat(100));
  const c = createCipheriv('aes-256-gcm', key, nonce);
  const payload = Buffer.concat([c.update(input), c.final()]);
  const file = Buffer.concat([Buffer.from('MPDOC2'), nonce, c.getAuthTag(), payload]);
  assert.deepEqual(decryptDocument(file, key.toString('base64url')), input);
  assert.throws(() => decryptDocument(file, randomBytes(32).toString('base64url')));
});
