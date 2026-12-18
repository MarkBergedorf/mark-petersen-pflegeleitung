import { createDecipheriv, createHash, timingSafeEqual } from 'node:crypto';

export const MAX_AGE_MS = 14 * 24 * 60 * 60 * 1000;

export const DOCUMENTS = Object.freeze({
  examen: { label: 'Examen als Altenpfleger', filename: 'Examen_Altenpfleger.pdf' },
  basis: { label: 'Zertifikat Verantwortliche Pflegefachkraft (Basis)', filename: 'Zertifikat_Verantwortliche_Pflegefachkraft.pdf' },
  aufbau: { label: 'Teilnahmebescheinigung Leitende Pflegefachkraft (Aufbau)', filename: 'Teilnahmebescheinigung_Leitende_Pflegefachkraft.pdf' },
  vertiefung: { label: 'Staatliche Anerkennung Einrichtungsleitung (Vertiefung)', filename: 'Staatliche_Anerkennung_Einrichtungsleitung.pdf' },
  arbeitszeugnis: { label: 'Arbeitszeugnis Optimal Pflegeteam', filename: 'Arbeitszeugnis_Optimal_Pflegeteam.pdf' },
});

export const ROLES = Object.freeze({
  teamleitung: { label: 'Wohnbereichsleitung / Teamleitung', files: ['examen', 'basis'] },
  pflegedienstleitung: { label: 'Pflegedienstleitung', files: ['examen', 'basis', 'aufbau', 'arbeitszeugnis'] },
  einrichtungsleitung: { label: 'Einrichtungsleitung', files: ['examen', 'basis', 'aufbau', 'vertiefung', 'arbeitszeugnis'] },
});

export function digest(value) {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

export function isAdmin(supplied, expected) {
  if (!expected || typeof supplied !== 'string') return false;
  const a = createHash('sha256').update(supplied).digest();
  const b = createHash('sha256').update(expected).digest();
  return timingSafeEqual(a, b);
}

export function validGrant(grant, now = Date.now()) {
  return Boolean(grant && ROLES[grant.role] &&
    Number.isSafeInteger(grant.createdAt) && Number.isSafeInteger(grant.expiresAt) &&
    grant.expiresAt === grant.createdAt + MAX_AGE_MS &&
    now >= grant.createdAt && now < grant.expiresAt);
}

export function fileAllowed(role, fileId) {
  return Boolean(ROLES[role]?.files.includes(fileId) && DOCUMENTS[fileId]);
}

export function decryptDocument(encrypted, keyBase64) {
  const input = Buffer.from(encrypted);
  const key = Buffer.from(keyBase64 || '', 'base64url');
  if (key.length !== 32 || input.length < 51 || input.subarray(0, 6).toString('ascii') !== 'MPDOC2') {
    throw new Error('Invalid encrypted document or key');
  }
  const nonce = input.subarray(6, 18);
  const tag = input.subarray(18, 34);
  const cipher = createDecipheriv('aes-256-gcm', key, nonce);
  cipher.setAuthTag(tag);
  const output = Buffer.concat([cipher.update(input.subarray(34)), cipher.final()]);
  if (output.subarray(0, 5).toString('ascii') !== '%PDF-') throw new Error('Invalid PDF');
  return output;
}
