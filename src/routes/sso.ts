import { Router, type Request, type Response } from 'express';
import { config } from '../config.ts';
import { get, run } from '../db/index.ts';
import { audit, createSession, destroySession, rateLimited, rememberPortalSuperAdmin, revokeUserSessions, type Role, type User } from '../lib/auth.ts';
import { sqlNow } from '../lib/format.ts';
import { html } from '../lib/html.ts';
import { PortalTokenError, portalEnabled, verifyPortalToken, type PortalRole } from '../lib/portal-sso.ts';
import { authPage } from '../views/layout.ts';
import { csrf } from '../views/ui.ts';

/**
 * Connexion unique depuis le portail.
 * 1. Le portail ouvre  /sso#access_token=…  (le fragment # n'est jamais envoyé au serveur ni journalisé).
 * 2. /static/app.js lit le jeton, efface l'adresse puis l'envoie en POST avec le jeton CSRF.
 * 3. Le serveur fait vérifier le jeton par Supabase, applique les rôles et ouvre une session l'application.
 */
const r = Router();

/** Rôle l'application donné à un compte créé automatiquement depuis le portail. */
const STAFF_ROLE: Record<PortalRole, Role> = {
  super_admin: 'admin',
  admin_app: 'admin',
  gestionnaire: 'editeur',
  membre: 'lecteur',
  client: 'lecteur',
  prospect: 'lecteur',
  affilie: 'lecteur',
};

function ssoError(req: Request, res: Response, text: string, status = 403): void {
  const back = config.portal.url ? html`<a class="btn btn-secondary btn-block" href="${config.portal.url}" target="_top">Retour au portail</a>` : '';
  res.status(status).send(authPage(req, res, 'Connexion via le portail', html`
    <h1>Connexion via le portail</h1>
    <div class="flash flash-error"><span>${text}</span></div>
    ${back}
    <p class="auth-links"><a href="/connexion">Connexion avec un mot de passe</a></p>
  `));
}

r.get('/sso', (req, res) => {
  if (!portalEnabled()) return void ssoError(req, res, "La connexion par le portail n'est pas configurée.", 404);
  res.setHeader('Cache-Control', 'no-store');
  // Page vide : aucune fenêtre ne s'affiche, le formulaire est envoyé aussitôt par /static/app.js
  res.send(String(html`<!doctype html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>…</title><meta name="robots" content="noindex"><link rel="stylesheet" href="/static/app.css?v=4">
<script src="/static/app.js?v=7" defer></script></head>
<body><form method="post" action="/sso" data-sso hidden>${csrf(req)}<input type="hidden" name="access_token" value=""></form>
<noscript><p style="padding:24px">Activez JavaScript pour vous connecter via le portail.</p></noscript></body></html>`));
});

// Déconnexion par lien : ferme la session ici puis renvoie au portail (?deconnexion=1), qui déconnecte le reste.
// Ne renvoie jamais que vers PORTAL_URL (pas de redirection ouverte).
r.get('/sso/deconnexion', async (req, res) => {
  if (req.user) await audit(req, 'auth.logout_portal', 'user', req.user.id);
  await destroySession(req, res);
  res.setHeader('Cache-Control', 'no-store');
  res.redirect(config.portal.url ? `${config.portal.url}/?deconnexion=1` : '/connexion');
});

r.post('/sso', async (req, res) => {
  if (!portalEnabled()) return void ssoError(req, res, "La connexion par le portail n'est pas configurée.", 404);
  if (await rateLimited(`sso-ip:${req.clientIp}`, 30, 15 * 60_000)) {
    return void ssoError(req, res, 'Trop de tentatives. Réessayez dans quelques minutes.', 429);
  }
  const token = typeof req.body?.access_token === 'string' ? req.body.access_token.trim() : '';

  let id;
  try {
    id = await verifyPortalToken(token);
  } catch (e) {
    if (e instanceof PortalTokenError) {
      await audit(req, 'sso.invalid_token', 'user', null);
      return void ssoError(req, res, 'Votre session du portail a expiré. Reconnectez-vous au portail puis rouvrez l’application.', 401);
    }
    console.error('SSO portail', e);
    return void ssoError(req, res, 'Le portail est momentanément injoignable. Réessayez dans un instant.', 502);
  }

  // Super-administrateur du portail : seul à voir le journal d'audit (noté ou retiré à chaque connexion)
  await rememberPortalSuperAdmin(id.email, id.role === 'super_admin').catch((e) => console.error('[sso] super-administrateur', (e as Error).message));

  if (!id.role) {
    await audit(req, 'sso.no_access', 'user', null, { email: id.email });
    return void ssoError(req, res, "Votre compte du portail n'a pas accès à l'espace association. Rejoignez-le depuis le portail ou demandez l'accès à un administrateur.");
  }

  let user = await get<User>('SELECT * FROM lectio.users WHERE email = ?', id.email);
  if (user && !user.active) {
    await audit(req, 'sso.inactive', 'user', user.id);
    return void ssoError(req, res, 'Votre compte est désactivé. Contactez un administrateur.');
  }
  if (!user) {
    const role = STAFF_ROLE[id.role];
    const newId = (await run('INSERT INTO lectio.users (email, name, role) VALUES (?, ?, ?)', id.email, id.name, role)).id;
    await audit(req, 'sso.user_created', 'user', newId, { role, portalRole: id.role });
    user = await get<User>('SELECT * FROM lectio.users WHERE id = ?', newId);
    if (!user) return void ssoError(req, res, 'Création du compte impossible. Réessayez.', 500);
  }

  // Même déroulé qu'une connexion classique (nouvelle session, double authentification l'application si activée)
  await destroySession(req, res);
  await createSession(req, res, user.id, !!user.totp_enabled);
  if (user.totp_enabled) return void res.redirect('/connexion/2fa');

  await run('UPDATE lectio.users SET last_login_at = ? WHERE id = ?', sqlNow(), user.id);
  req.user = user;
  await audit(req, 'auth.login_sso', 'user', user.id, { portalRole: id.role });
  res.redirect('/');
});

/**
 * Déconnexion unique, appelée en arrière-plan par le portail (sans fenêtre ni redirection) :
 * le portail envoie le jeton de sa session, Supabase le vérifie, puis toutes les sessions de
 * ce compte sont fermées ici. Réponse toujours vide : rien n'est révélé à l'appelant.
 */
r.post('/sso/deconnexion-portail', async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Cross-Origin-Resource-Policy', 'cross-origin'); // appel venant du portail (autre adresse)
  const token = typeof req.body?.access_token === 'string' ? req.body.access_token.trim() : '';
  try {
    if (token && portalEnabled() && !(await rateLimited(`slo-ip:${req.clientIp}`, 60, 15 * 60_000))) {
      const id = await verifyPortalToken(token);
      const user = await get<{ id: number }>('SELECT id FROM users WHERE email = ?', id.email);
      if (user) {
        await revokeUserSessions(user.id);
        await audit(req, 'auth.logout_portal', 'user', user.id);
      }
    }
  } catch (e) {
    if (!(e instanceof PortalTokenError)) console.error('[sso] déconnexion demandée par le portail', (e as Error).message);
  }
  res.status(204).end();
});

export default r;
