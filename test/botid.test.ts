import { test } from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';

delete process.env.VERCEL;
const { botidScriptTag, requireHuman, BOTID_ROUTES } = await import('../src/lib/botid.ts');

async function serve(): Promise<{ url: string; close: () => void }> {
  const app = express();
  app.post('/connexion', requireHuman, (_req, res) => res.redirect('/tableau-de-bord'));
  return await new Promise((resolve) => {
    const server = app.listen(0, '127.0.0.1', () => {
      const { port } = server.address() as { port: number };
      resolve({ url: `http://127.0.0.1:${port}`, close: () => server.close() });
    });
  });
}

test('BotID : inactif hors Vercel (pas de script, formulaires classiques)', () => {
  assert.equal(botidScriptTag(), '');
});

test('BotID : script et routes protégées sur Vercel, niveau basic uniquement', async () => {
  process.env.VERCEL = '1';
  try {
    const fresh = '../src/lib/botid.ts?vercel'; // nouvelle instance du module, évaluée avec VERCEL=1
    const mod: typeof import('../src/lib/botid.ts') = await import(fresh);
    const tag = mod.botidScriptTag();
    assert.match(tag, /^<script src="\/static\/botid\.js\?v=\d+" data-routes="[^"<>]+" defer><\/script>$/);
    const routes = JSON.parse(tag.match(/data-routes="([^"]+)"/)![1].replace(/&quot;/g, '"').replace(/&amp;/g, '&'));
    assert.deepEqual(routes.map((r: { path: string }) => r.path), ['/connexion', '/mot-de-passe-oublie']);
    assert.ok(BOTID_ROUTES.every((r) => r.method === 'POST' && r.advancedOptions.checkLevel === 'basic'));
  } finally {
    delete process.env.VERCEL;
  }
});

test('BotID : redirection classique sans le script, en-tête lu par le script sinon', async () => {
  const { url, close } = await serve();
  try {
    const plain = await fetch(`${url}/connexion`, { method: 'POST', redirect: 'manual' });
    assert.equal(plain.status, 302);
    assert.equal(plain.headers.get('location'), '/tableau-de-bord');

    const viaScript = await fetch(`${url}/connexion`, { method: 'POST', redirect: 'manual', headers: { 'X-Botid-Form': '1' } });
    assert.equal(viaScript.status, 200);
    assert.equal(viaScript.headers.get('x-botid-location'), '/tableau-de-bord');
    assert.equal(viaScript.headers.get('location'), null);
  } finally {
    close();
  }
});
