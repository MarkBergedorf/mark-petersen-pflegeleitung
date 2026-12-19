const ORIGIN = 'https://markbergedorf.github.io';
const DOCUMENT_BASE = `${ORIGIN}/mark-petersen-pflegeleitung/geschuetzt/`;
const FOURTEEN_DAYS = 14 * 24 * 60 * 60 * 1000;

const DOCUMENTS = {
  examen: { label: 'Examen als Altenpfleger', filename: 'Examen_Altenpfleger.pdf' },
  basis: { label: 'Zertifikat Verantwortliche Pflegefachkraft (Basis)', filename: 'Zertifikat_Verantwortliche_Pflegefachkraft.pdf' },
  aufbau: { label: 'Teilnahmebescheinigung Leitende Pflegefachkraft (Aufbau)', filename: 'Teilnahmebescheinigung_Leitende_Pflegefachkraft.pdf' },
  vertiefung: { label: 'Staatliche Anerkennung Einrichtungsleitung (Vertiefung)', filename: 'Staatliche_Anerkennung_Einrichtungsleitung.pdf' },
  arbeitszeugnis: { label: 'Arbeitszeugnis Optimal Pflegeteam', filename: 'Arbeitszeugnis_Optimal_Pflegeteam.pdf' },
};
const ROLES = {
  teamleitung: ['examen', 'basis'],
  pflegedienstleitung: ['examen', 'basis', 'aufbau', 'arbeitszeugnis'],
  einrichtungsleitung: ['examen', 'basis', 'aufbau', 'vertiefung', 'arbeitszeugnis'],
};

function reply(body, status = 200) {
  return Response.json(body, { status, headers: {
    'Cache-Control': 'no-store', 'Access-Control-Allow-Origin': ORIGIN, 'Vary': 'Origin',
    'X-Content-Type-Options': 'nosniff',
  } });
}

function decodeBase64Url(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value)) throw new Error('Invalid key');
  const raw = atob(value.replace(/-/g, '+').replace(/_/g, '/'));
  return Uint8Array.from(raw, char => char.charCodeAt(0));
}

function toBase64Url(bytes) {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

async function digest(value) {
  const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value));
  return Array.from(new Uint8Array(hash), byte => byte.toString(16).padStart(2, '0')).join('');
}

async function authorizedAdmin(supplied, expected) {
  if (typeof supplied !== 'string' || !expected) return false;
  // Compare fixed-length digests; no secret is returned to the browser.
  const [a, b] = await Promise.all([digest(supplied), digest(expected)]);
  let difference = 0;
  for (let i = 0; i < a.length; i++) difference |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return difference === 0;
}

function validGrant(grant, now = Date.now()) {
  return !!(grant && Object.hasOwn(ROLES, grant.role) && Number.isSafeInteger(grant.createdAt) &&
    Number.isSafeInteger(grant.expiresAt) && grant.expiresAt === grant.createdAt + FOURTEEN_DAYS &&
    now >= grant.createdAt && now < grant.expiresAt);
}

export async function decryptDocument(encrypted, encodedKey) {
  const bytes = new Uint8Array(encrypted);
  if (bytes.length < 51 || new TextDecoder().decode(bytes.subarray(0, 6)) !== 'MPDOC2') throw new Error('Invalid document');
  const keyBytes = decodeBase64Url(encodedKey);
  if (keyBytes.length !== 32) throw new Error('Invalid key');
  const key = await crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['decrypt']);
  const authenticated = new Uint8Array(bytes.length - 34 + 16);
  authenticated.set(bytes.subarray(34));
  authenticated.set(bytes.subarray(18, 34), bytes.length - 34);
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes.subarray(6, 18), tagLength: 128 }, key, authenticated);
  if (new TextDecoder().decode(new Uint8Array(plain).subarray(0, 5)) !== '%PDF-') throw new Error('Invalid PDF');
  return plain;
}

// All grants live in one strongly consistent Durable Object. Its binding is not public.
export class ApplicationGrants {
  constructor(ctx) { this.storage = ctx.storage; }
  async fetch(request) {
    const data = await request.json();
    const now = Date.now();
    if (data.action === 'create') {
      if (await this.storage.get(data.id)) return reply({ collision: true }, 409);
      await this.storage.put(data.id, data.grant);
      return reply({ stored: true }, 201);
    }
    if (data.action === 'get') {
      const grant = await this.storage.get(data.id);
      if (grant && !validGrant(grant, now)) await this.storage.delete(data.id);
      return reply({ grant: validGrant(grant, now) ? grant : null });
    }
    if (data.action === 'list') {
      const active = [];
      for (const [id, grant] of await this.storage.list({ prefix: 'token/' })) {
        if (validGrant(grant, now)) active.push({ id: id.slice(6), ...grant });
        else await this.storage.delete(id);
      }
      active.sort((a, b) => b.createdAt - a.createdAt);
      return reply({ active });
    }
    if (data.action === 'revoke') {
      await this.storage.delete(data.id);
      return reply({ revoked: true });
    }
    return reply({ error: 'Ungültige Aktion.' }, 400);
  }
}

async function lookup(stub, action, extra = {}) {
  const response = await stub.fetch('https://internal/grants', { method: 'POST', body: JSON.stringify({ action, ...extra }) });
  if (!response.ok) throw new Error('Grant storage unavailable');
  return response.json();
}

export default {
  async fetch(request, env) {
    if (request.headers.get('Origin') !== ORIGIN) return reply({ error: 'Unerlaubter Zugriff.' }, 403);
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: {
      'Access-Control-Allow-Origin': ORIGIN, 'Access-Control-Allow-Methods': 'POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type', 'Access-Control-Max-Age': '600', 'Vary': 'Origin',
    } });
    if (request.method !== 'POST') return reply({ error: 'Methode nicht erlaubt.' }, 405);
    if (Number(request.headers.get('Content-Length') || 0) > 2048) return reply({ error: 'Anfrage zu groß.' }, 413);
    if (!env.APPLICATION_ADMIN_SECRET || !env.APPLICATION_DOCUMENT_KEY) return reply({ error: 'Dienst ist noch nicht eingerichtet.' }, 503);
    let data;
    try {
      const body = await request.text();
      if (body.length > 2048) return reply({ error: 'Anfrage zu groß.' }, 413);
      data = JSON.parse(body);
      if (!data || typeof data !== 'object') throw new Error('Invalid JSON');
    } catch { return reply({ error: 'Ungültige Anfrage.' }, 400); }

    const stub = env.APPLICATION_GRANTS.get(env.APPLICATION_GRANTS.idFromName('application-grants'));
    try {
      if (['create', 'list', 'revoke'].includes(data.action)) {
        if (!await authorizedAdmin(data.adminSecret, env.APPLICATION_ADMIN_SECRET)) return reply({ error: 'Nicht berechtigt.' }, 401);
        if (data.action === 'create') {
          if (!Object.hasOwn(ROLES, data.role)) return reply({ error: 'Unbekannte Position.' }, 400);
          const password = toBase64Url(crypto.getRandomValues(new Uint8Array(24)));
          const createdAt = Date.now(), expiresAt = createdAt + FOURTEEN_DAYS;
          const label = typeof data.label === 'string' ? data.label.trim().slice(0, 100) : '';
          const grant = { role: data.role, label, createdAt, expiresAt };
          await lookup(stub, 'create', { id: 'token/' + await digest(password), grant });
          return reply({ password, ...grant }, 201);
        }
        if (data.action === 'list') return reply(await lookup(stub, 'list'));
        if (typeof data.id !== 'string' || !/^[a-f0-9]{64}$/.test(data.id)) return reply({ error: 'Ungültige Kennung.' }, 400);
        return reply(await lookup(stub, 'revoke', { id: 'token/' + data.id }));
      }
      if (typeof data.password !== 'string' || !/^[A-Za-z0-9_-]{32}$/.test(data.password)) return reply({ error: 'Passwort ungültig oder abgelaufen.' }, 401);
      const { grant } = await lookup(stub, 'get', { id: 'token/' + await digest(data.password) });
      if (!validGrant(grant)) return reply({ error: 'Passwort ungültig oder abgelaufen.' }, 401);
      if (data.action === 'access') return reply({ role: grant.role, expiresAt: grant.expiresAt,
        documents: ROLES[grant.role].map(id => ({ id, ...DOCUMENTS[id] })) });
      if (data.action !== 'download' || !ROLES[grant.role].includes(data.file)) return reply({ error: 'Dokument nicht freigegeben.' }, 403);
      const source = await fetch(DOCUMENT_BASE + data.file + '.bin', { cache: 'no-store' });
      if (!source.ok) return reply({ error: 'Dokument derzeit nicht verfügbar.' }, 503);
      const plain = await decryptDocument(await source.arrayBuffer(), env.APPLICATION_DOCUMENT_KEY);
      return new Response(plain, { headers: {
        'Content-Type': 'application/pdf', 'Content-Disposition': `attachment; filename="${DOCUMENTS[data.file].filename}"`,
        'Cache-Control': 'no-store, private', 'X-Content-Type-Options': 'nosniff',
        'Access-Control-Allow-Origin': ORIGIN, 'Vary': 'Origin',
      } });
    } catch { return reply({ error: 'Der Dienst ist vorübergehend nicht verfügbar.' }, 503); }
  },
};
