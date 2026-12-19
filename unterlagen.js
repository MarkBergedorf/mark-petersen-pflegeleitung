'use strict';
const input = document.getElementById('password');
const list = document.getElementById('documents');
const status = document.getElementById('status');
const open = document.getElementById('open');
const api = window.APPLICATION_API_URL;

async function call(action, extra = {}) {
  if (!api) throw new Error('Die Nachweise sind noch nicht eingerichtet.');
  const response = await fetch(api, { method: 'POST', cache: 'no-store', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ action, password: input.value, ...extra }) });
  if (action === 'download' && response.ok) return response.blob();
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || 'Anfrage fehlgeschlagen.');
  return data;
}

open.addEventListener('click', async () => {
  list.replaceChildren();
  if (!input.value.trim()) { status.textContent = 'Bitte geben Sie das Passwort ein.'; input.focus(); return; }
  open.disabled = true;
  status.textContent = 'Passwort wird geprüft …';
  try {
    const result = await call('access');
    status.textContent = `${result.documents.length} Nachweise freigegeben. Passwort gültig bis ${new Date(result.expiresAt).toLocaleString('de-DE')}.`;
    for (const entry of result.documents) {
      const item = document.createElement('li');
      const label = document.createElement('span'); label.textContent = entry.label;
      const button = document.createElement('button'); button.type = 'button'; button.textContent = 'PDF herunterladen';
      button.addEventListener('click', async () => {
        button.disabled = true;
        status.textContent = 'Download wird vorbereitet …';
        try {
          const blob = await call('download', { file: entry.id });
          const url = URL.createObjectURL(blob);
          const anchor = document.createElement('a');
          anchor.href = url; anchor.download = entry.filename; document.body.append(anchor); anchor.click(); anchor.remove();
          setTimeout(() => URL.revokeObjectURL(url), 60000);
          status.textContent = 'Das PDF wurde zum Download bereitgestellt.';
        } catch (error) { status.textContent = error.message; }
        finally { button.disabled = false; }
      });
      item.append(label, button); list.append(item);
    }
  } catch (error) { status.textContent = error.message; }
  finally { open.disabled = false; }
});
