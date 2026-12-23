'use strict';
const api = window.APPLICATION_API_URL;
const admin = document.getElementById('admin');
const status = document.getElementById('status');
const result = document.getElementById('result');
const active = document.getElementById('active');

async function call(action, extra = {}) {
  if (!api) throw new Error('Der Passwortdienst ist noch nicht eingerichtet.');
  const response = await fetch(api, { method: 'POST', cache: 'no-store', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ action, adminSecret: admin.value, ...extra }) });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || 'Anfrage fehlgeschlagen.');
  return data;
}

document.getElementById('create').addEventListener('click', async event => {
  const button = event.currentTarget;
  if (!admin.value) { status.textContent = 'Bitte geben Sie den Administrationsschlüssel (APPLICATION_ADMIN_SECRET) ein.'; return; }
  result.hidden = true;
  button.disabled = true;
  status.textContent = 'Passwort wird erstellt …';
  try {
    const data = await call('create', { role: document.getElementById('role').value, label: document.getElementById('label').value });
    result.textContent = `Neues Passwort: ${data.password} · Gültig bis ${new Date(data.expiresAt).toLocaleString('de-DE')}. Bitte jetzt kopieren.`;
    result.hidden = false;
    status.textContent = 'Das Passwort ist bereit. Andere aktive Passwörter bleiben gültig.';
  } catch (error) { status.textContent = error.message; }
  finally { button.disabled = false; }
});

document.getElementById('list').addEventListener('click', async event => {
  const button = event.currentTarget;
  button.disabled = true;
  active.replaceChildren();
  try {
    const data = await call('list');
    status.textContent = `${data.active.length} aktive Passwörter. Die Passwortzeichen werden aus Sicherheitsgründen nicht erneut angezeigt.`;
    for (const grant of data.active) {
      const item = document.createElement('li');
      const span = document.createElement('span');
      span.textContent = `${grant.label || 'Bewerbung'} · ${grant.role} · gültig bis ${new Date(grant.expiresAt).toLocaleString('de-DE')}`;
      const revoke = document.createElement('button'); revoke.type = 'button'; revoke.textContent = 'Widerrufen';
      revoke.addEventListener('click', async () => {
        revoke.disabled = true;
        try { await call('revoke', { id: grant.id }); item.remove(); status.textContent = 'Passwort widerrufen.'; }
        catch (error) { status.textContent = error.message; revoke.disabled = false; }
      });
      item.append(span, revoke); active.append(item);
    }
  } catch (error) { status.textContent = error.message; }
  finally { button.disabled = false; }
});
