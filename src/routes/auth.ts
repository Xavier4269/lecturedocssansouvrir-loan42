import { Router, type Request, type Response } from 'express';
import QRCode from 'qrcode';
import { all, get, run, setting } from '../db/index.ts';
import {
  audit, completeMfa, createSession, destroySession, flash, rateLimited, requireLogin, resetRate, revokeUserSessions, type User,
} from '../lib/auth.ts';
import { fmtDateTime, sqlNow } from '../lib/format.ts';
import { html, raw } from '../lib/html.ts';
import { sendMail } from '../lib/mailer.ts';
import {
  decrypt, encrypt, hashPassword, newTotpSecret, passwordPolicyError, randomToken, sha256, totpUri, verifyPassword, verifyTotp,
} from '../lib/security.ts';
import { Form } from '../lib/validate.ts';
import { config, smtpEnabled } from '../config.ts';
import { appPage, authPage } from '../views/layout.ts';
import { card, csrf, field, input, pageHeader, postBtn } from '../views/ui.ts';
import { requireHuman } from '../lib/botid.ts';

const r = Router();

const MAX_FAILS = 5;
const LOCK_MINUTES = 15;

function safeNext(next: unknown): string {
  const n = typeof next === 'string' ? next : '';
  return /^\/(?![/\\])[\w\-/?=&%.]*$/.test(n) ? n : '';
}

const landing = (_user: Pick<User, 'role'>): string => '/';

// ---------------------------------------------------------------------------
// Connexion
// ---------------------------------------------------------------------------
function loginForm(req: Request, res: Response, error?: string, email = ''): string {
  return authPage(req, res, 'Connexion', html`
    <h1>Connexion</h1>
    <p class="muted">Accédez à la bibliothèque de documents Pages.</p>
    ${error ? html`<div class="flash flash-error"><span>${error}</span></div>` : ''}
    <form method="post" action="/connexion" class="stack">
      ${csrf(req)}
      <input type="hidden" name="next" value="${safeNext(req.query.next ?? req.body?.next)}">
      ${field('Adresse e-mail', input('email', email, { type: 'email', required: true, autocomplete: 'username', autofocus: true }))}
      ${field('Mot de passe', input('password', '', { type: 'password', required: true, autocomplete: 'current-password' }))}
      <button class="btn btn-primary btn-block" type="submit">Se connecter</button>
    </form>
    <p class="auth-links"><a href="/mot-de-passe-oublie">Mot de passe oublié ?</a></p>
    ${config.portal.url ? html`<a class="btn btn-secondary btn-block" href="${config.portal.url}" target="_top">Se connecter avec le portail</a>` : ''}
  `);
}

r.get('/connexion', (req, res) => {
  if (req.user && !req.mfaPending) return void res.redirect(landing(req.user));
  res.send(loginForm(req, res));
});

r.post('/connexion', requireHuman, async (req, res) => {
  const f = new Form(req.body);
  const email = (f.text('email', { max: 254 }) || '').toLowerCase();
  const password = f.raw('password').slice(0, 200);
  const generic = 'E-mail ou mot de passe incorrect.';

  if (await rateLimited(`login-ip:${req.clientIp}`, 30, 15 * 60_000) || await rateLimited(`login-email:${email}`, 10, 15 * 60_000)) {
    await audit(req, 'auth.rate_limited', 'user', null, { email });
    return void res.status(429).send(loginForm(req, res, 'Trop de tentatives. Réessayez dans quelques minutes.', email));
  }

  const user = await get<User & { password_hash: string | null; locked_until: string | null; failed_logins: number }>(
    'SELECT * FROM lectio.users WHERE email = ?', email,
  );
  const ok = await verifyPassword(password, user?.password_hash);

  if (!user || !user.active) {
    await audit(req, 'auth.login_failed', 'user', null, { email });
    return void res.status(401).send(loginForm(req, res, generic, email));
  }
  if (user.locked_until && user.locked_until > sqlNow()) {
    await audit(req, 'auth.login_locked', 'user', user.id);
    return void res.status(423).send(loginForm(req, res, `Compte temporairement verrouillé après plusieurs échecs. Réessayez dans ${LOCK_MINUTES} minutes.`, email));
  }
  if (!ok) {
    const fails = user.failed_logins + 1;
    await run('UPDATE lectio.users SET failed_logins = ?, locked_until = ? WHERE id = ?', fails >= MAX_FAILS ? 0 : fails, fails >= MAX_FAILS ? sqlNow(LOCK_MINUTES * 60_000) : null, user.id);
    await audit(req, fails >= MAX_FAILS ? 'auth.account_locked' : 'auth.login_failed', 'user', user.id);
    return void res.status(401).send(loginForm(req, res, generic, email));
  }

  await resetRate(`login-email:${email}`);
  await run('UPDATE lectio.users SET failed_logins = 0, locked_until = NULL WHERE id = ?', user.id);
  await destroySession(req, res); // fixation de session : toujours un nouveau jeton
  await createSession(req, res, user.id, !!user.totp_enabled);

  if (user.totp_enabled) {
    const next = safeNext(f.raw('next'));
    return void res.redirect(`/connexion/2fa${next ? `?next=${encodeURIComponent(next)}` : ''}`);
  }
  await run('UPDATE lectio.users SET last_login_at = ? WHERE id = ?', sqlNow(), user.id);
  req.user = user;
  await audit(req, 'auth.login', 'user', user.id);
  res.redirect(safeNext(f.raw('next')) || landing(user));
});

// ---------------------------------------------------------------------------
// Double authentification (TOTP)
// ---------------------------------------------------------------------------
r.get('/connexion/2fa', requireLogin, (req, res) => {
  if (!req.mfaPending) return void res.redirect(landing(req.user!));
  res.send(authPage(req, res, 'Vérification', html`
    <h1>Vérification en deux étapes</h1>
    <p class="muted">Saisissez le code à 6 chiffres affiché dans votre application d'authentification.</p>
    <form method="post" action="/connexion/2fa" class="stack">
      ${csrf(req)}
      <input type="hidden" name="next" value="${safeNext(req.query.next)}">
      ${field('Code de vérification', input('code', '', { inputmode: 'numeric', autocomplete: 'one-time-code', required: true, pattern: '[0-9 ]{6,7}', maxlength: 7, autofocus: true }))}
      <button class="btn btn-primary btn-block" type="submit">Vérifier</button>
    </form>
    <form method="post" action="/deconnexion" class="auth-links">${csrf(req)}<button class="link" type="submit">Annuler et se déconnecter</button></form>
  `));
});

r.post('/connexion/2fa', requireLogin, async (req, res) => {
  const user = req.user!;
  if (!req.mfaPending) return void res.redirect(landing(user));
  const key = `mfa:${req.sessionId}`;
  if (await rateLimited(key, 5, 15 * 60_000)) {
    await audit(req, 'auth.mfa_too_many', 'user', user.id);
    await destroySession(req, res);
    flash(res, 'error', 'Trop de codes invalides. Reconnectez-vous.');
    return void res.redirect('/connexion');
  }
  const f = new Form(req.body);
  const step = verifyTotp(decrypt(user.totp_secret_enc), f.raw('code'), user.totp_last_step);
  if (step === null) {
    await audit(req, 'auth.mfa_failed', 'user', user.id);
    flash(res, 'error', 'Code invalide. Réessayez.');
    return void res.redirect('/connexion/2fa');
  }
  await resetRate(key);
  await run('UPDATE lectio.users SET totp_last_step = ?, last_login_at = ? WHERE id = ?', step, sqlNow(), user.id);
  await completeMfa(req);
  await audit(req, 'auth.login', 'user', user.id, { mfa: true });
  res.redirect(safeNext(f.raw('next')) || landing(user));
});

r.post('/deconnexion', async (req, res) => {
  if (req.user) await audit(req, 'auth.logout', 'user', req.user.id);
  await destroySession(req, res);
  // Déconnexion unique : on déconnecte aussi du portail
  res.redirect(config.portal.url ? `${config.portal.url}/?deconnexion=1` : '/connexion');
});

// ---------------------------------------------------------------------------
// Mot de passe oublié / invitation
// ---------------------------------------------------------------------------
export async function issueUserToken(userId: number, purpose: 'reset' | 'invite'): Promise<string> {
  const token = randomToken(32);
  await run('UPDATE lectio.user_tokens SET used_at = ? WHERE user_id = ? AND purpose = ? AND used_at IS NULL', sqlNow(), userId, purpose);
  await run(
    'INSERT INTO lectio.user_tokens (id, user_id, purpose, expires_at) VALUES (?, ?, ?, ?)',
    sha256(token), userId, purpose, sqlNow((purpose === 'invite' ? 7 * 24 : 1) * 3600_000),
  );
  return `${config.baseUrl}/mot-de-passe/${token}`;
}

r.get('/mot-de-passe-oublie', (req, res) => {
  if (!smtpEnabled()) {
    return void res.send(authPage(req, res, 'Mot de passe oublié', html`
      <h1>Mot de passe oublié</h1>
      <p class="muted">Demandez à un administrateur de générer un lien de réinitialisation depuis la page Utilisateurs.
        Pour des raisons de sécurité, aucun mot de passe n'est jamais envoyé ni affiché.</p>
      <p class="auth-links"><a href="/connexion">Retour à la connexion</a></p>`));
  }
  res.send(authPage(req, res, 'Mot de passe oublié', html`
    <h1>Mot de passe oublié</h1>
    <p class="muted">Indiquez votre adresse e-mail : si un compte existe, vous recevrez un lien de réinitialisation valable 1 heure.</p>
    <form method="post" action="/mot-de-passe-oublie" class="stack">
      ${csrf(req)}
      ${field('Adresse e-mail', input('email', '', { type: 'email', required: true, autocomplete: 'email', autofocus: true }))}
      <button class="btn btn-primary btn-block" type="submit">Envoyer le lien</button>
    </form>
    <p class="auth-links"><a href="/connexion">Retour à la connexion</a></p>
  `));
});

r.post('/mot-de-passe-oublie', requireHuman, async (req, res) => {
  const f = new Form(req.body);
  const email = f.email('email');
  if (smtpEnabled() && email && !await rateLimited(`reset-ip:${req.clientIp}`, 5, 3600_000) && !await rateLimited(`reset-email:${email}`, 3, 3600_000)) {
    const user = await get<User>('SELECT * FROM lectio.users WHERE email = ? AND active = 1', email);
    if (user) {
      const link = await issueUserToken(user.id, 'reset');
      await sendMail(
        user.email,
        `Réinitialisation de votre mot de passe — ${setting('org_name')}`,
        `Bonjour ${user.name},\n\nPour choisir un nouveau mot de passe, ouvrez ce lien (valable 1 heure) :\n${link}\n\nSi vous n'êtes pas à l'origine de cette demande, ignorez ce message.`,
      );
      await audit(req, 'auth.reset_requested', 'user', user.id);
    }
  }
  // Réponse identique que le compte existe ou non (pas d'énumération)
  flash(res, 'info', 'Si un compte correspond à cette adresse, un e-mail vient de vous être envoyé.');
  res.redirect('/connexion');
});

async function tokenUser(token: string) {
  if (!/^[A-Za-z0-9_-]{30,60}$/.test(token)) return undefined;
  return await get<{ token_id: string; purpose: string; user_id: number; email: string; name: string }>(
    `SELECT t.id AS token_id, t.purpose, u.id AS user_id, u.email, u.name FROM lectio.user_tokens t JOIN lectio.users u ON u.id = t.user_id
     WHERE t.id = ? AND t.used_at IS NULL AND t.expires_at > ? AND u.active = 1`,
    sha256(token), sqlNow(),
  );
}

function resetForm(req: Request, res: Response, token: string, t: { purpose: string; email: string }, error?: string): string {
  return authPage(req, res, 'Nouveau mot de passe', html`
    <h1>${t.purpose === 'invite' ? 'Activez votre accès' : 'Nouveau mot de passe'}</h1>
    <p class="muted">Compte : <strong>${t.email}</strong>. Minimum 12 caractères ; une phrase de passe est idéale.</p>
    ${error ? html`<div class="flash flash-error"><span>${error}</span></div>` : ''}
    <form method="post" action="/mot-de-passe/${token}" class="stack">
      ${csrf(req)}
      ${field('Nouveau mot de passe', input('password', '', { type: 'password', required: true, autocomplete: 'new-password', autofocus: true }))}
      ${field('Confirmation', input('confirm', '', { type: 'password', required: true, autocomplete: 'new-password' }))}
      <button class="btn btn-primary btn-block" type="submit">Enregistrer</button>
    </form>
  `);
}

r.get('/mot-de-passe/:token', async (req, res) => {
  const t = await tokenUser(req.params.token);
  if (!t) {
    flash(res, 'error', 'Ce lien est invalide ou a expiré. Faites une nouvelle demande.');
    return void res.redirect('/mot-de-passe-oublie');
  }
  res.send(resetForm(req, res, req.params.token, t));
});

r.post('/mot-de-passe/:token', async (req, res) => {
  const t = await tokenUser(req.params.token);
  if (!t) {
    flash(res, 'error', 'Ce lien est invalide ou a expiré.');
    return void res.redirect('/mot-de-passe-oublie');
  }
  const f = new Form(req.body);
  const pw = f.raw('password');
  const err = pw !== f.raw('confirm') ? 'Les deux mots de passe ne correspondent pas.' : passwordPolicyError(pw, [t.email.split('@')[0], ...t.name.split(' ')]);
  if (err) return void res.status(400).send(resetForm(req, res, req.params.token, t, err));
  await run('UPDATE lectio.users SET password_hash = ?, password_changed_at = ?, failed_logins = 0, locked_until = NULL WHERE id = ?', await hashPassword(pw), sqlNow(), t.user_id);
  await run('UPDATE lectio.user_tokens SET used_at = ? WHERE id = ?', sqlNow(), t.token_id);
  await revokeUserSessions(t.user_id);
  await audit(null, t.purpose === 'invite' ? 'auth.invite_accepted' : 'auth.password_reset', 'user', t.user_id);
  flash(res, 'success', 'Mot de passe enregistré. Vous pouvez vous connecter.');
  res.redirect('/connexion');
});

// ---------------------------------------------------------------------------
// Mon compte : sécurité (mot de passe, 2FA, sessions)
// ---------------------------------------------------------------------------
async function securityPage(req: Request, res: Response): Promise<string> {
  const user = req.user!;
  const sessions = await all<{ id: string; ip: string; user_agent: string; created_at: string; last_seen_at: string }>(
    'SELECT id, ip, user_agent, created_at, last_seen_at FROM lectio.sessions WHERE user_id = ? AND mfa_pending = 0 ORDER BY last_seen_at DESC',
    user.id,
  );
  let totpBlock;
  if (user.totp_enabled) {
    totpBlock = html`<p><span class="badge badge-green">Activée</span> Votre compte est protégé par un code à usage unique.</p>
      <form method="post" action="/compte/2fa/desactiver" class="row-form">${csrf(req)}
        ${field('Code actuel pour désactiver', input('code', '', { inputmode: 'numeric', required: true, maxlength: 7 }))}
        <button class="btn btn-danger" type="submit">Désactiver</button></form>`;
  } else {
    const secret = newTotpSecret();
    const qr = await QRCode.toString(totpUri(secret, user.email, setting('org_name')), { type: 'svg', margin: 1, width: 180 });
    totpBlock = html`<div class="totp-setup">
      <div class="qr">${raw(qr)}</div>
      <div>
        <ol class="steps"><li>Installez une application d'authentification (Aegis, Google Authenticator, 1Password, Microsoft Authenticator…).</li>
        <li>Scannez le QR code ou saisissez la clé : <code class="secret">${secret.replace(/(.{4})/g, '$1 ')}</code></li>
        <li>Entrez le code affiché pour confirmer.</li></ol>
        <form method="post" action="/compte/2fa/activer" class="row-form">${csrf(req)}
          <input type="hidden" name="secret" value="${secret}">
          ${field('Code de vérification', input('code', '', { inputmode: 'numeric', required: true, maxlength: 7, autocomplete: 'one-time-code' }))}
          <button class="btn btn-primary" type="submit">Activer la 2FA</button></form>
      </div></div>`;
  }

  const body = html`
    ${pageHeader('Sécurité du compte', { subtitle: `${user.name} · ${user.email}` })}
    ${req.query.obligatoire ? html`<div class="flash flash-info"><span>La double authentification est obligatoire pour accéder aux documents. Activez-la ci-dessous pour continuer.</span></div>` : ''}
    <div class="grid-2">
      ${card('Mot de passe', html`<form method="post" action="/compte/mot-de-passe" class="stack">${csrf(req)}
        ${field('Mot de passe actuel', input('current', '', { type: 'password', required: true, autocomplete: 'current-password' }))}
        ${field('Nouveau mot de passe', input('password', '', { type: 'password', required: true, autocomplete: 'new-password' }), { hint: '12 caractères minimum.' })}
        ${field('Confirmation', input('confirm', '', { type: 'password', required: true, autocomplete: 'new-password' }))}
        <div><button class="btn btn-primary" type="submit">Changer le mot de passe</button></div></form>`)}
      ${card('Double authentification (2FA)', totpBlock)}
    </div>
    ${card('Sessions actives', html`<table class="table"><thead><tr><th>Appareil</th><th>Adresse IP</th><th>Ouverte le</th><th>Dernière activité</th><th></th></tr></thead><tbody>
      ${sessions.map((s) => html`<tr><td class="truncate">${s.user_agent || '—'}</td><td>${s.ip}</td><td>${fmtDateTime(s.created_at)}</td><td>${fmtDateTime(s.last_seen_at)}</td>
        <td class="right">${s.id === req.sessionId ? html`<span class="badge badge-blue">Cette session</span>` : ''}</td></tr>`)}
      </tbody></table>`, { flush: true, actions: sessions.length > 1 ? postBtn(req, '/compte/sessions/revoquer', 'Déconnecter les autres sessions', { tone: 'secondary' }) : '' })}
  `;
  return appPage(req, res, 'Sécurité', body);
}

r.get('/compte/securite', requireLogin, async (req, res) => {
  res.send(await securityPage(req, res));
});

r.post('/compte/mot-de-passe', requireLogin, async (req, res) => {
  const user = req.user!;
  const f = new Form(req.body);
  const row = await get<{ password_hash: string }>('SELECT password_hash FROM lectio.users WHERE id = ?', user.id);
  if (await rateLimited(`pwchange:${user.id}`, 5, 15 * 60_000) || !(await verifyPassword(f.raw('current'), row?.password_hash))) {
    flash(res, 'error', 'Mot de passe actuel incorrect.');
    return void res.redirect('/compte/securite');
  }
  const pw = f.raw('password');
  const err = pw !== f.raw('confirm') ? 'Les deux mots de passe ne correspondent pas.' : passwordPolicyError(pw, [user.email.split('@')[0], ...user.name.split(' ')]);
  if (err) {
    flash(res, 'error', err);
    return void res.redirect('/compte/securite');
  }
  await run('UPDATE lectio.users SET password_hash = ?, password_changed_at = ? WHERE id = ?', await hashPassword(pw), sqlNow(), user.id);
  await revokeUserSessions(user.id, req.sessionId);
  await audit(req, 'auth.password_changed', 'user', user.id);
  flash(res, 'success', 'Mot de passe modifié. Vos autres sessions ont été déconnectées.');
  res.redirect('/compte/securite');
});

r.post('/compte/2fa/activer', requireLogin, async (req, res) => {
  const user = req.user!;
  const f = new Form(req.body);
  const secret = f.raw('secret');
  if (!/^[A-Z2-7]{32}$/.test(secret)) return void res.redirect('/compte/securite');
  const step = verifyTotp(secret, f.raw('code'));
  if (step === null) {
    flash(res, 'error', "Code invalide : vérifiez l'heure de votre téléphone et réessayez.");
    return void res.redirect('/compte/securite');
  }
  await run('UPDATE lectio.users SET totp_secret_enc = ?, totp_enabled = 1, totp_last_step = ? WHERE id = ?', encrypt(secret), step, user.id);
  await revokeUserSessions(user.id, req.sessionId);
  await audit(req, 'auth.mfa_enabled', 'user', user.id);
  flash(res, 'success', 'Double authentification activée.');
  res.redirect('/compte/securite');
});

r.post('/compte/2fa/desactiver', requireLogin, async (req, res) => {
  const user = req.user!;
  const f = new Form(req.body);
  if (setting('enforce_2fa') === '1') {
    flash(res, 'error', 'La double authentification est obligatoire pour tous les comptes (Paramètres › Sécurité).');
    return void res.redirect('/compte/securite');
  }
  if (await rateLimited(`mfa-off:${user.id}`, 5, 15 * 60_000) || verifyTotp(decrypt(user.totp_secret_enc), f.raw('code'), user.totp_last_step) === null) {
    flash(res, 'error', 'Code invalide.');
    return void res.redirect('/compte/securite');
  }
  await run('UPDATE lectio.users SET totp_secret_enc = NULL, totp_enabled = 0, totp_last_step = 0 WHERE id = ?', user.id);
  await audit(req, 'auth.mfa_disabled', 'user', user.id);
  flash(res, 'success', 'Double authentification désactivée.');
  res.redirect('/compte/securite');
});

r.post('/compte/sessions/revoquer', requireLogin, async (req, res) => {
  await revokeUserSessions(req.user!.id, req.sessionId);
  await audit(req, 'auth.sessions_revoked', 'user', req.user!.id);
  flash(res, 'success', 'Les autres sessions ont été déconnectées.');
  res.redirect('/compte/securite');
});

export default r;
