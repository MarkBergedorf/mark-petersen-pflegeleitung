import { getStore } from '@netlify/blobs';
import { validGrant } from './document-core.mjs';

export default async function cleanup() {
  const tokens = getStore({ name: 'application-access', region: 'eu-central-1', consistency: 'strong' });
  for await (const page of tokens.list({ prefix: 'token/', paginate: true })) {
    for (const entry of page.blobs) {
      const grant = await tokens.get(entry.key, { type: 'json' });
      if (grant && !validGrant(grant)) await tokens.delete(entry.key);
    }
  }
  return new Response('Abgelaufene Passwörter bereinigt.');
}

export const config = { schedule: '@daily' };
