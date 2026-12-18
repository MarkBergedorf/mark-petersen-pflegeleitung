import { getStore } from '@netlify/blobs';
import { randomBytes } from 'node:crypto';
import { DOCUMENTS, ROLES, MAX_AGE_MS, digest, isAdmin, validGrant, fileAllowed, decryptDocument } from './document-core.mjs';

const origin = 'https://markbergedorf.github.io';
const documentBase = 'https://markbergedorf.github.io/mark-petersen-pflegeleitung/geschuetzt/';
const store = () => getStore({ name: 'application-access', region: 'eu-central-1', consistency: 'strong' });

function reply(body, status = 200, extra = {}) {
  return new Response(JSON.stringify(body), { status, headers: {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Access-Control-Allow-Origin': origin,
    'Vary': 'Origin',
    ...extra,
  } });
}

function authorizedAdmin(input) {
  return isAdmin(input, process.env.APPLICATION_ADMIN_SECRET);
}

async function grantFor(input) {
  if (typeof input !== 'string' || !/^[A-Za-z0-9_-]{32}$/.test(input)) return null;
  const key = 'token/' + digest(input);
  const grant = await store().get(key, { type: 'json' });
  if (grant && !validGrant(grant)) await store().delete(key);
  return validGrant(grant) ? grant : null;
}

export default async function handler(request) {
  const requestOrigin = request.headers.get('Origin');
  if (requestOrigin !== origin) return reply({ error: 'Unerlaubter Zugriff.' }, 403);
  if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: {
    'Access-Control-Allow-Origin': origin,
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Access-Control-Max-Age': '600',
    'Vary': 'Origin',
  } });
  if (request.method !== 'POST') return reply({ error: 'Methode nicht erlaubt.' }, 405);
  if (Number(request.headers.get('Content-Length') || 0) > 2048) return reply({ error: 'Anfrage zu groß.' }, 413);
  if (!process.env.APPLICATION_ADMIN_SECRET || !process.env.APPLICATION_DOCUMENT_KEY) {
    return reply({ error: 'Dienst ist noch nicht eingerichtet.' }, 503);
  }

  let data;
  try {
    const body = await request.text();
    if (body.length > 2048) return reply({ error: 'Anfrage zu groß.' }, 413);
    data = JSON.parse(body);
  } catch { return reply({ error: 'Ungültige Anfrage.' }, 400); }
  if (!data || typeof data !== 'object') return reply({ error: 'Ungültige Anfrage.' }, 400);

  try {
    if (data.action === 'create') {
      if (!authorizedAdmin(data.adminSecret)) return reply({ error: 'Nicht berechtigt.' }, 401);
      if (!ROLES[data.role]) return reply({ error: 'Unbekannte Position.' }, 400);
      const password = randomBytes(24).toString('base64url');
      const createdAt = Date.now();
      const expiresAt = createdAt + MAX_AGE_MS;
      const label = typeof data.label === 'string' ? data.label.trim().slice(0, 100) : '';
      const record = { role: data.role, label, createdAt, expiresAt };
      const result = await store().setJSON('token/' + digest(password), record, { onlyIfNew: true });
      if (!result.modified) throw new Error('Token collision');
      return reply({ password, role: data.role, label, createdAt, expiresAt }, 201);
    }

    if (data.action === 'list') {
      if (!authorizedAdmin(data.adminSecret)) return reply({ error: 'Nicht berechtigt.' }, 401);
      const active = [];
      const tokens = store();
      for await (const page of tokens.list({ prefix: 'token/', paginate: true })) {
        for (const entry of page.blobs) {
          const record = await tokens.get(entry.key, { type: 'json' });
          if (validGrant(record)) active.push({ id: entry.key.slice(6), ...record });
          else if (record) await tokens.delete(entry.key);
        }
      }
      active.sort((a, b) => b.createdAt - a.createdAt);
      return reply({ active });
    }

    if (data.action === 'revoke') {
      if (!authorizedAdmin(data.adminSecret)) return reply({ error: 'Nicht berechtigt.' }, 401);
      if (typeof data.id !== 'string' || !/^[a-f0-9]{64}$/.test(data.id)) return reply({ error: 'Ungültige Kennung.' }, 400);
      await store().delete('token/' + data.id);
      return reply({ revoked: true });
    }

    const grant = await grantFor(data.password);
    if (!grant) return reply({ error: 'Passwort ungültig oder abgelaufen.' }, 401);
    if (data.action === 'access') {
      return reply({ role: grant.role, expiresAt: grant.expiresAt,
        documents: ROLES[grant.role].files.map(id => ({ id, ...DOCUMENTS[id] })) });
    }
    if (data.action !== 'download' || !fileAllowed(grant.role, data.file)) {
      return reply({ error: 'Dokument nicht freigegeben.' }, 403);
    }
    const source = await fetch(documentBase + data.file + '.bin', { cache: 'no-store' });
    if (!source.ok) return reply({ error: 'Dokument derzeit nicht verfügbar.' }, 503);
    const plain = decryptDocument(await source.arrayBuffer(), process.env.APPLICATION_DOCUMENT_KEY);
    return new Response(plain, { status: 200, headers: {
      'Content-Type': 'application/pdf',
      'Content-Disposition': `attachment; filename="${DOCUMENTS[data.file].filename}"`,
      'Cache-Control': 'no-store, private',
      'X-Content-Type-Options': 'nosniff',
      'Access-Control-Allow-Origin': origin,
      'Vary': 'Origin',
    } });
  } catch {
    return reply({ error: 'Der Dienst ist vorübergehend nicht verfügbar.' }, 503);
  }
}
