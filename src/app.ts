import express, { type NextFunction, type Request, type Response } from 'express';
import path from 'node:path';
import { config, storageRemote } from './config.ts';
import { run, scalar, withContext } from './db/index.ts';
import { csrfMiddleware, requireUser, sessionMiddleware, wantsJson } from './lib/auth.ts';
import { sqlNow } from './lib/format.ts';
import { html } from './lib/html.ts';
import { portalDeletionSignal, syncPortalDeletions } from './lib/portal-deletions.ts';
import { safeEqual } from './lib/security.ts';
import { processStaleUploads, reanalyzeOutdated } from './services/documents.ts';
import { appPage, authPage } from './views/layout.ts';
import { empty } from './views/ui.ts';

import authRoutes from './routes/auth.ts';
import ssoRoutes from './routes/sso.ts';
import viewerRoutes from './routes/viewer.ts';
import documentRoutes from './routes/documents.ts';
import adminRoutes from './routes/admin.ts';
import categoryRoutes from './routes/categories.ts';

/** Application Express, sans écoute réseau : utilisée par Vercel (api/index.js) et par le serveur local. */
const app = express();
app.disable('x-powered-by');
app.set('trust proxy', config.trustProxy ? 1 : false);
app.set('query parser', 'simple');

// Contexte par requête (utilisateur courant pour l'historique data_history)
app.use((_req, _res, next) => withContext(() => next()));

// ---------------------------------------------------------------------------
// En-têtes de sécurité
// ---------------------------------------------------------------------------
// Le navigateur envoie les fichiers directement au stockage Supabase (URL signée) : seule origine externe autorisée.
const connectSrc = ["'self'", ...(storageRemote() ? [config.supabase.origin] : [])].join(' ');

app.use((_req: Request, res: Response, next: NextFunction) => {
  res.setHeader(
    'Content-Security-Policy',
    [
      "default-src 'self'",
      "script-src 'self'",
      "style-src-elem 'self'",
      "style-src-attr 'unsafe-inline'",
      "img-src 'self' data:",
      "font-src 'self'",
      `connect-src ${connectSrc}`,
      // Le portail est autorisé : « Se déconnecter » redirige vers lui (déconnexion unique)
      `form-action 'self'${config.portal.url ? ' ' + new URL(config.portal.url).origin : ''}`,
      // Seul le portail peut afficher l'application dans un cadre (menu commun)
      `frame-ancestors ${config.portal.url ? new URL(config.portal.url).origin : "'none'"}`,
      "base-uri 'none'",
      "object-src 'none'",
      ...(config.secureCookies ? ['upgrade-insecure-requests'] : []),
    ].join('; '),
  );
  res.setHeader('X-Content-Type-Options', 'nosniff');
  if (!config.portal.url) res.setHeader('X-Frame-Options', 'DENY'); // sinon frame-ancestors (ci-dessus) limite au portail
  res.setHeader('Referrer-Policy', 'same-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  if (config.secureCookies) res.setHeader('Strict-Transport-Security', 'max-age=63072000; includeSubDomains');
  next();
});

app.use('/static', express.static(path.join(config.root, 'public'), { maxAge: config.isProd ? '1h' : 0, index: false, dotfiles: 'deny' }));
app.get('/robots.txt', (_req, res) => void res.type('text/plain').send('User-agent: *\nDisallow: /\n'));
app.get('/sante', async (_req, res) => {
  try {
    res.json({ ok: (await scalar('SELECT 1')) === 1 });
  } catch {
    res.status(503).json({ ok: false });
  }
});

// ---------------------------------------------------------------------------
// Tâche planifiée (Vercel Cron) : nettoyage, relance des analyses interrompues
// ---------------------------------------------------------------------------
export async function housekeeping(): Promise<{ reanalyzed: number; upgraded: number }> {
  await run('DELETE FROM lectio.sessions WHERE expires_at < ? OR last_seen_at < ?', sqlNow(), sqlNow(-config.sessionIdleMinutes * 60_000));
  await run('DELETE FROM lectio.user_tokens WHERE expires_at < ?', sqlNow(-7 * 86_400_000));
  await run('DELETE FROM lectio.rate_limits WHERE reset_at < now()');
  const reanalyzed = await processStaleUploads();
  const upgraded = (await reanalyzeOutdated(null, 30_000)).done;
  return { reanalyzed, upgraded };
}

app.get('/taches/quotidiennes', async (req, res) => {
  const auth = String(req.headers.authorization || '');
  if (!config.cronSecret || !safeEqual(auth, `Bearer ${config.cronSecret}`)) return void res.status(401).json({ error: 'non autorisé' });
  // Comptes supprimés sur le portail : copie locale effacée (rattrapage quotidien)
  const portail = await syncPortalDeletions().catch((e: Error) => ({ error: e.message }));
  res.json({ ok: true, ...(await housekeeping()), portail });
});

// Le portail signale la suppression d'un compte : effacement immédiat (sans session ni jeton CSRF)
app.post('/sso/suppression-portail', portalDeletionSignal);

app.use(express.urlencoded({ extended: false, limit: '64kb', parameterLimit: 200 }));
app.use(express.json({ limit: '16kb' }));
app.use(sessionMiddleware);
app.use(csrfMiddleware);
app.use((req, res, next) => {
  // Les pages et données authentifiées ne doivent jamais être mises en cache
  if (req.user) res.setHeader('Cache-Control', 'no-store');
  next();
});

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------
app.use(ssoRoutes);
app.use(authRoutes);
const protectedRoutes = express.Router();
protectedRoutes.use(requireUser);
protectedRoutes.use(viewerRoutes);
protectedRoutes.use(documentRoutes);
protectedRoutes.use(categoryRoutes);
protectedRoutes.use(adminRoutes);
app.use(protectedRoutes);

// ---------------------------------------------------------------------------
// 404 & erreurs
// ---------------------------------------------------------------------------
const errorPage = (req: Request, res: Response, title: string, message: string) => {
  const body = empty(title, message, html`<a class="btn btn-secondary" href="/">Retour aux documents</a>`);
  return req.user && !req.mfaPending ? appPage(req, res, title, body) : authPage(req, res, title, body);
};

app.use((req: Request, res: Response) => {
  res.status(404);
  if (wantsJson(req)) return void res.json({ error: 'Introuvable.' });
  res.send(errorPage(req, res, 'Page introuvable', "La page demandée n'existe pas ou a été déplacée."));
});

app.use((err: Error & { status?: number; statusCode?: number; type?: string }, req: Request, res: Response, _next: NextFunction) => {
  let status = err.status ?? err.statusCode ?? 500;
  if (err.type === 'entity.too.large') status = 413;
  if (status >= 500) console.error(`[${new Date().toISOString()}] ${req.method} ${req.originalUrl}`, err);
  const message = status >= 500 ? 'Une erreur inattendue est survenue. Elle a été journalisée.' : status === 413 ? 'Fichier ou requête trop volumineux.' : err.message;
  if (res.headersSent) return;
  res.status(status);
  if (wantsJson(req)) return void res.json({ error: message });
  res.send(errorPage(req, res, status === 403 ? 'Accès refusé' : status === 404 ? 'Introuvable' : 'Erreur', message));
});

export default app;
