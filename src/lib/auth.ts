import type { NextFunction, Request, Response } from 'express';
import { config } from '../config.ts';
import { get, loadSettings, run, scalar, setContextUser, setSetting, setting } from '../db/index.ts';
import { sqlNow } from './format.ts';
import { hmac, randomToken, safeEqual, sha256 } from './security.ts';

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------
export type Role = 'admin' | 'editeur' | 'lecteur';

export interface User {
  id: number;
  email: string;
  name: string;
  role: Role;
  totp_enabled: number;
  totp_secret_enc: string | null;
  totp_last_step: number;
  active: number;
}

interface SessionRow {
  id: string;
  user_id: number;
  csrf: string;
  mfa_pending: number;
  created_at: string;
  last_seen_at: string;
  expires_at: string;
}

declare global {
  namespace Express {
    interface Request {
      user?: User;
      sessionId?: string;
      mfaPending?: boolean;
      csrfToken: string;
      clientIp: string;
    }
  }
}

export const ROLES: Role[] = ['admin', 'editeur', 'lecteur'];

export const ROLE_LABELS: Record<Role, string> = {
  admin: 'Administrateur',
  editeur: 'Éditeur',
  lecteur: 'Lecture seule',
};

export type Perm = 'docs:read' | 'docs:write' | 'settings' | 'users' | 'audit';

const PERMS: Record<Role, Perm[]> = {
  admin: ['docs:read', 'docs:write', 'settings', 'users', 'audit'],
  editeur: ['docs:read', 'docs:write'],
  lecteur: ['docs:read'],
};

// Journal d'audit : réservé aux super-administrateurs du portail, quel que soit le rôle dans l'application
export const can = (user: User | undefined, perm: Perm): boolean =>
  !!user && (perm === 'audit' ? isPortalSuperAdmin(user) : (PERMS[user.role] ?? []).includes(perm));

// ---------------------------------------------------------------------------
// Super-administrateurs du portail (seuls à voir le journal d'audit)
// ---------------------------------------------------------------------------
const SUPER_ADMINS_KEY = 'portal_super_admins';

function portalSuperAdmins(): string[] {
  try {
    const list: unknown = JSON.parse(setting(SUPER_ADMINS_KEY) || '[]');
    return Array.isArray(list) ? list.filter((e): e is string => typeof e === 'string') : [];
  } catch {
    return [];
  }
}

/** Super-administrateur du portail : noté à chaque connexion par le portail (voir rememberPortalSuperAdmin). */
export function isPortalSuperAdmin(user: { email?: string | null } | undefined): boolean {
  return !!user?.email && portalSuperAdmins().includes(user.email.toLowerCase());
}

/**
 * Note (ou retire) un super-administrateur du portail, d'après le rôle lu à la connexion par le portail.
 * Réglage interne : la page Paramètres ne l'affiche pas et ne peut pas le modifier.
 */
export async function rememberPortalSuperAdmin(email: string, isSuper: boolean): Promise<void> {
  const e = email.toLowerCase();
  const list = portalSuperAdmins();
  if (list.includes(e) === isSuper) return;
  await setSetting(SUPER_ADMINS_KEY, JSON.stringify(isSuper ? [...list, e].sort() : list.filter((x) => x !== e)));
}

// ---------------------------------------------------------------------------
// Cookies
// ---------------------------------------------------------------------------
const SESSION_COOKIE = config.secureCookies ? '__Host-lectio_sid' : 'lectio_sid';
const XSRF_COOKIE = config.secureCookies ? '__Host-lectio_xsrf' : 'lectio_xsrf';
const FLASH_COOKIE = 'lectio_flash';
/** Session ouverte dans le cadre (iframe) du portail : cookie à part, limité au portail (voir cookieOptions). */
const FRAME_SESSION_COOKIE = `${SESSION_COOKIE}_portail`;

/** Page affichée dans le cadre du portail (en-tête envoyé par le navigateur, une page ne peut pas le falsifier). */
export const isEmbedded = (req: Request): boolean => !!config.portal.url && req.headers['sec-fetch-dest'] === 'iframe';

/**
 * Dans le cadre du portail, qui est un autre site, un cookie « Lax » serait refusé par le navigateur.
 * Il est donc « None » mais « Partitioned » : utilisable uniquement à l'intérieur du portail.
 * Hors du portail, rien ne change (« Lax »).
 */
function cookieOptions(res: Response) {
  const frame = config.secureCookies && isEmbedded(res.req);
  return {
    httpOnly: true,
    secure: config.secureCookies,
    sameSite: frame ? 'none' as const : 'lax' as const,
    path: '/',
    ...(frame ? { partitioned: true } : {}),
  };
}

const sessionCookie = (req: Request): string => (isEmbedded(req) ? FRAME_SESSION_COOKIE : SESSION_COOKIE);

export function parseCookies(req: Request): Record<string, string> {
  const out: Record<string, string> = {};
  const header = req.headers.cookie;
  if (!header) return out;
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    const k = part.slice(0, i).trim();
    if (!k || k in out) continue;
    try {
      out[k] = decodeURIComponent(part.slice(i + 1).trim());
    } catch {
      /* cookie mal formé : ignoré */
    }
  }
  return out;
}

export function setCookie(res: Response, name: string, value: string, maxAgeSec?: number): void {
  res.cookie(name, value, {
    ...cookieOptions(res),
    ...(maxAgeSec !== undefined ? { maxAge: maxAgeSec * 1000 } : {}),
  });
}

export const clearCookie = (res: Response, name: string): void => {
  res.clearCookie(name, cookieOptions(res));
};

// ---------------------------------------------------------------------------
// Sessions (jeton opaque aléatoire ; seule son empreinte SHA-256 est stockée)
// ---------------------------------------------------------------------------
export async function createSession(req: Request, res: Response, userId: number, mfaPending: boolean): Promise<void> {
  const token = randomToken(32);
  const now = sqlNow();
  await run(
    `INSERT INTO lectio.sessions (id, user_id, csrf, mfa_pending, ip, user_agent, created_at, last_seen_at, expires_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    sha256(token), userId, randomToken(24), mfaPending ? 1 : 0, req.clientIp,
    String(req.headers['user-agent'] || '').slice(0, 300), now, now, sqlNow(config.sessionAbsoluteHours * 3600_000),
  );
  setCookie(res, sessionCookie(req), token);
}

export async function destroySession(req: Request, res: Response): Promise<void> {
  if (req.sessionId) await run('DELETE FROM lectio.sessions WHERE id = ?', req.sessionId);
  clearCookie(res, sessionCookie(req));
}

export async function completeMfa(req: Request): Promise<void> {
  // Nouveau jeton CSRF après élévation de privilège
  if (req.sessionId) await run('UPDATE lectio.sessions SET mfa_pending = 0, csrf = ? WHERE id = ?', randomToken(24), req.sessionId);
}

export const revokeUserSessions = async (userId: number, exceptId?: string): Promise<void> => {
  await run('DELETE FROM lectio.sessions WHERE user_id = ? AND id <> ?', userId, exceptId ?? '');
};

// Fréquence d'écriture de « vu pour la dernière fois » : 5 min, ou 1/6 du délai d'inactivité s'il est plus court
const LAST_SEEN_EVERY_MS = Math.min(5 * 60_000, config.sessionIdleMinutes * 10_000);

/** Middleware : charge la session, l'utilisateur et le jeton CSRF. */
export async function sessionMiddleware(req: Request, res: Response, next: NextFunction): Promise<void> {
  req.clientIp = (req.ip || req.socket.remoteAddress || '').replace(/^::ffff:/, '');
  await loadSettings();
  const cookies = parseCookies(req);
  // Requêtes du cadre (chargement des aperçus…) : la session du cadre sert à défaut de session classique
  const token = isEmbedded(req) ? cookies[FRAME_SESSION_COOKIE] : cookies[SESSION_COOKIE] ?? cookies[FRAME_SESSION_COOKIE];

  if (token && token.length < 100) {
    const id = sha256(token);
    // Session et utilisateur en une seule requête (avant : deux requêtes à chaque page)
    const s = await get<SessionRow & { u: User | null }>(
      `SELECT s.*, (SELECT to_jsonb(x) FROM (SELECT id, email, name, role, totp_enabled, totp_secret_enc, totp_last_step, active FROM lectio.users WHERE id = s.user_id) x) AS u FROM lectio.sessions s WHERE s.id = ?`, id);
    const now = sqlNow();
    const idleLimit = sqlNow(-config.sessionIdleMinutes * 60_000);
    if (s && s.expires_at > now && s.last_seen_at > idleLimit) {
      const user = s.u ?? undefined;
      if (user && user.active) {
        req.user = user;
        setContextUser(`${user.name} <${user.email}> #${user.id}`);
        req.sessionId = id;
        req.mfaPending = !!s.mfa_pending;
        req.csrfToken = s.csrf;
        if (s.last_seen_at < sqlNow(-LAST_SEEN_EVERY_MS)) await run('UPDATE lectio.sessions SET last_seen_at = ? WHERE id = ?', now, id);
      } else {
        await run('DELETE FROM lectio.sessions WHERE id = ?', id);
      }
    } else if (s) {
      await run('DELETE FROM lectio.sessions WHERE id = ?', id);
    }
    if (!req.user) clearCookie(res, sessionCookie(req));
  }

  if (!req.csrfToken) {
    // Visiteur anonyme : jeton CSRF dérivé (HMAC) d'un cookie aléatoire
    let seed = cookies[XSRF_COOKIE];
    if (!seed || !/^[A-Za-z0-9_-]{20,64}$/.test(seed)) {
      seed = randomToken(24);
      setCookie(res, XSRF_COOKIE, seed);
    }
    req.csrfToken = hmac(`csrf:${seed}`);
  }
  next();
}

// ---------------------------------------------------------------------------
// CSRF : jeton synchronisé (champ _csrf ou en-tête X-CSRF-Token) + contrôle de l'origine
// ---------------------------------------------------------------------------
function safeOrigin(url: string): string {
  try {
    return new URL(url).origin;
  } catch {
    return 'invalid';
  }
}

function originOk(req: Request): boolean {
  const origin = req.headers.origin || (req.headers.referer ? safeOrigin(req.headers.referer) : '');
  if (!origin) return true; // anciens navigateurs : le jeton reste vérifié
  const self = `${req.protocol}://${req.get('host')}`;
  return origin === config.baseOrigin || origin === self;
}

export function verifyCsrf(req: Request): boolean {
  const body = (req.body ?? {}) as Record<string, unknown>;
  const sent = typeof body._csrf === 'string' ? body._csrf : String(req.headers['x-csrf-token'] || '');
  return originOk(req) && !!sent && safeEqual(sent, req.csrfToken);
}

export function csrfMiddleware(req: Request, res: Response, next: NextFunction): void {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
  // La déconnexion ne doit jamais échouer : si la session a déjà expiré ou a été fermée par le
  // portail (déconnexion unique), le jeton de la page n'est plus valable. Se déconnecter sans jeton
  // ne présente pas de risque (la même action existe déjà en GET via /sso/deconnexion).
  // L'appel du portail (/sso/deconnexion-portail) est authentifié par son jeton, sans cookie.
  if (req.path === '/deconnexion' || req.path === '/sso/deconnexion-portail') return next();
  if (String(req.headers['content-type'] || '').startsWith('multipart/form-data')) {
    res.status(415).send('Type de contenu non pris en charge.');
    return;
  }
  if (!verifyCsrf(req)) {
    res.status(403);
    if (wantsJson(req)) return void res.json({ error: 'Jeton de sécurité invalide ou expiré. Rechargez la page et réessayez.' });
    res.send('Jeton de sécurité invalide ou expiré. Rechargez la page et réessayez.');
    return;
  }
  next();
}

export const wantsJson = (req: Request): boolean => String(req.headers.accept || '').includes('application/json');

// ---------------------------------------------------------------------------
// Garde-fous d'accès
// ---------------------------------------------------------------------------
const ALLOWED_DURING_MFA = new Set(['/connexion/2fa', '/deconnexion']);
const ALLOWED_WITHOUT_2FA = new Set(['/compte/securite', '/compte/2fa/activer', '/deconnexion']);

/** Utilisateur connecté (pages de compte, accessibles pendant la vérification 2FA si nécessaire). */
export function requireLogin(req: Request, res: Response, next: NextFunction): void {
  if (!req.user) return void res.redirect('/connexion');
  if (req.mfaPending && !ALLOWED_DURING_MFA.has(req.path)) return void res.redirect('/connexion/2fa');
  next();
}

/** Utilisateur connecté, double authentification validée (et activée si l'organisation l'exige). */
export function requireUser(req: Request, res: Response, next: NextFunction): void {
  if (!req.user) {
    if (wantsJson(req)) return void res.status(401).json({ error: 'Session expirée : reconnectez-vous.' });
    return void res.redirect(`/connexion?next=${encodeURIComponent(req.originalUrl)}`);
  }
  if (req.mfaPending && !ALLOWED_DURING_MFA.has(req.path)) {
    if (wantsJson(req)) return void res.status(401).json({ error: 'Vérification en deux étapes requise.' });
    return void res.redirect('/connexion/2fa');
  }
  if (setting('enforce_2fa') === '1' && !req.user.totp_enabled && !ALLOWED_WITHOUT_2FA.has(req.path)) {
    if (wantsJson(req)) return void res.status(403).json({ error: 'Activez la double authentification pour continuer.' });
    return void res.redirect('/compte/securite?obligatoire=1');
  }
  next();
}

export function requirePerm(perm: Perm) {
  return (req: Request, _res: Response, next: NextFunction): void => {
    if (!can(req.user, perm)) return next(new ForbiddenError());
    next();
  };
}

export class HttpError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export class ForbiddenError extends HttpError {
  constructor() {
    super(403, "Vous n'avez pas les droits nécessaires pour cette action.");
  }
}

export class NotFoundError extends HttpError {
  constructor(what = 'Élément') {
    super(404, `${what} introuvable.`);
  }
}

// ---------------------------------------------------------------------------
// Messages flash (cookie signé, lu une seule fois)
// ---------------------------------------------------------------------------
export type Flash = { type: 'success' | 'error' | 'info'; text: string };

export function flash(res: Response, type: Flash['type'], text: string): void {
  const payload = Buffer.from(JSON.stringify({ type, text: text.slice(0, 500) })).toString('base64url');
  setCookie(res, FLASH_COOKIE, `${payload}.${hmac(`flash:${payload}`)}`, 60);
}

export function readFlash(req: Request, res: Response): Flash | null {
  const c = parseCookies(req)[FLASH_COOKIE];
  if (!c) return null;
  clearCookie(res, FLASH_COOKIE);
  const [payload, sig] = c.split('.');
  if (!payload || !sig || !safeEqual(sig, hmac(`flash:${payload}`))) return null;
  try {
    return JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as Flash;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Journal d'audit
// ---------------------------------------------------------------------------
export async function audit(req: Request | null, action: string, entity?: string, entityId?: number | null, details?: unknown): Promise<void> {
  await run(
    'INSERT INTO lectio.audit_log (user_id, user_label, ip, action, entity, entity_id, details) VALUES (?, ?, ?, ?, ?, ?, ?)',
    req?.user?.id ?? null,
    req?.user ? `${req.user.name} <${req.user.email}>` : req ? 'Visiteur' : 'Système',
    req?.clientIp ?? null,
    action,
    entity ?? null,
    entityId ?? null,
    details === undefined ? null : typeof details === 'string' ? details : JSON.stringify(details),
  );
}

// ---------------------------------------------------------------------------
// Limitation de débit (fenêtre fixe, stockée en base : partagée entre instances Vercel)
// ---------------------------------------------------------------------------
export async function rateLimited(key: string, max: number, windowMs: number): Promise<boolean> {
  return Boolean(await scalar<boolean>('SELECT lectio.rate_hit(?, ?, ?)', key.slice(0, 300), max, windowMs));
}

export async function resetRate(key: string): Promise<void> {
  await run('DELETE FROM lectio.rate_limits WHERE key = ?', key.slice(0, 300));
}
