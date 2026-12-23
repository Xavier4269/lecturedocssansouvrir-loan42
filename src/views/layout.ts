import type { Request, Response } from 'express';
import { can, isEmbedded, readFlash, ROLE_LABELS, type Perm } from '../lib/auth.ts';
import { html, raw, safeColor, type SafeHtml } from '../lib/html.ts';
import { initials } from '../lib/format.ts';
import { settings } from '../db/index.ts';
import { csrf, icon } from './ui.ts';
import { profileMenu, spaceBanner, type Space, type SpaceKey } from './spaces.ts';
import { config } from '../config.ts';
import { botidScriptTag } from '../lib/botid.ts';

type NavItem = { label: string; href: string; icon: string; perm?: Perm };

const NAV: { title: string; items: NavItem[] }[] = [
  {
    title: 'Consultation',
    items: [
      { label: 'Documents', href: '/', icon: 'book', perm: 'docs:read' },
      { label: 'Catégories', href: '/categories', icon: 'layers', perm: 'docs:write' },
    ],
  },
  {
    title: 'Administration',
    items: [
      { label: 'Utilisateurs', href: '/utilisateurs', icon: 'users', perm: 'users' },
      { label: "Journal d'audit", href: '/audit', icon: 'lock', perm: 'audit' },
      { label: 'Paramètres', href: '/parametres', icon: 'sliders', perm: 'settings' },
    ],
  },
];

// ---------------------------------------------------------------------------
// Affichage dans le portail : son menu de gauche reprend celui de l'application
// ---------------------------------------------------------------------------
/** Informations lues par /static/app.js, qui les envoie au portail (et à lui seul). */
function portalMeta(req: Request): SafeHtml {
  if (!isEmbedded(req)) return html``;
  const user = req.mfaPending ? undefined : req.user;
  const item = (label: string, href: string) => ({ label, href, active: isActive(req, href), count: 0 });
  const menu = !user ? [] : [
    ...NAV.map((g) => ({ title: g.title, items: g.items.filter((i) => !i.perm || can(user, i.perm)).map((i) => item(i.label, i.href)) })),
    { title: 'Mon espace', items: [item('Mon compte et sécurité', '/compte/securite')] },
  ].filter((g) => g.items.length);
  const page = { menu, login: !req.user && req.path === '/connexion' };
  return html`<meta name="portail" content="${JSON.stringify(page)}" data-origine="${new URL(config.portal.url).origin}">`;
}

/** Classe qui masque les menus de l'application quand le portail les affiche. */
const embedClass = (req: Request): string => (isEmbedded(req) ? ' embed' : '');

function head(req: Request, title: string, org: Record<string, string>, scripts: string[] = []): SafeHtml {
  return html`<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
  <meta name="theme-color" content="#f6f7f9">
  <meta name="robots" content="noindex, nofollow">
  <title>${title} · ${org.org_name}</title>
  <link rel="stylesheet" href="/static/app.css?v=3">
  <link rel="icon" href="/static/favicon.svg" type="image/svg+xml">
  <script src="/static/app.js?v=6" defer></script>
  ${portalMeta(req)}
  ${raw(botidScriptTag())}
  ${scripts.map((s) => html`<script src="/static/${s}" defer></script>`)}
</head>`;
}

export function flashBox(req: Request, res: Response): SafeHtml {
  const f = readFlash(req, res);
  if (!f) return html``;
  return html`<div class="flash flash-${f.type}" role="status">${icon(f.type === 'error' ? 'alert' : 'check')}<span>${f.text}</span><button type="button" class="flash-close" data-dismiss aria-label="Fermer">${icon('x')}</button></div>`;
}

function isActive(req: Request, href: string): boolean {
  const p = req.originalUrl.split('?')[0].replace(/\/+$/, '') || '/';
  if (href === '/') return p === '/';
  return p === href || p.startsWith(`${href}/`);
}

const brand = (org: Record<string, string>) => html`<a class="brand" href="/">
  <span class="brand-logo">${initials(org.org_name) || 'L'}</span>
  <span class="brand-text"><strong>${org.org_name}</strong><small>${org.org_subtitle || 'Documents Pages'}</small></span>
</a>`;

// ---------------------------------------------------------------------------
// Sélecteur d'espace (menu du profil)
// ---------------------------------------------------------------------------
// Pas d'espace personnel : le sélecteur relie la consultation des documents et l'administration.
const ADMIN_PATHS = ['/utilisateurs', '/audit', '/parametres'];

function userSpaces(req: Request): Space[] {
  const user = req.user!;
  const spaces: Space[] = [{ key: 'gestion', label: 'Documents', hint: 'Consulter et classer les documents', href: '/', icon: 'book' }];
  if (can(user, 'settings') || can(user, 'users')) {
    spaces.push({ key: 'admin', label: 'Administration', hint: 'Paramètres, utilisateurs, journaux', href: can(user, 'settings') ? '/parametres' : '/utilisateurs', icon: 'shield' });
  }
  return spaces;
}

function currentSpace(req: Request): SpaceKey {
  const p = req.originalUrl.split('?')[0].replace(/\/+$/, '') || '/';
  return ADMIN_PATHS.some((a) => p === a || p.startsWith(`${a}/`)) ? 'admin' : 'gestion';
}

/** Menu du profil (comptes qui ont au moins deux espaces), sinon le lien habituel vers le compte. */
function meBlock(req: Request, spaces: Space[], space: SpaceKey): SafeHtml {
  const user = req.user!;
  if (spaces.length < 2) {
    return html`<a class="me" href="/compte/securite" title="Mon compte et sécurité">
        <span class="avatar">${initials(user.name)}</span>
        <span class="me-text"><strong>${user.name}</strong><small>${ROLE_LABELS[user.role]}</small></span>
      </a>`;
  }
  return profileMenu(req, {
    name: user.name, role: ROLE_LABELS[user.role], avatar: html`<span class="avatar">${initials(user.name)}</span>`,
    spaces, current: space, placement: 'up',
    links: [{ label: 'Mon compte et sécurité', href: '/compte/securite', icon: 'lock' }],
  });
}

function sidebarFoot(req: Request): SafeHtml {
  const spaces = userSpaces(req);
  return html`<div class="sidebar-foot">
    ${meBlock(req, spaces, currentSpace(req))}
    <form method="post" action="/deconnexion">${csrf(req)}<button class="icon-btn" title="Se déconnecter" aria-label="Se déconnecter">${icon('logout')}</button></form>
  </div>`;
}

const htmlStyle = (org: Record<string, string>) => `--accent:${safeColor(org.org_color, '#4f46e5')}`;

/** Pages de l'espace connecté avec barre latérale de navigation (administration, compte). */
export function appPage(req: Request, res: Response, title: string, body: unknown): string {
  const org = settings();
  const user = req.user!;
  const nav = NAV.map((g) => {
    const items = g.items.filter((i) => !i.perm || can(user, i.perm));
    if (!items.length) return '';
    return html`<div class="nav-group"><span class="nav-title">${g.title}</span>
      ${items.map((i) => html`<a href="${i.href}" class="nav-item ${isActive(req, i.href) ? 'active' : ''}">${icon(i.icon)}<span>${i.label}</span></a>`)}</div>`;
  });
  return '<!doctype html>' + html`<html lang="fr" style="${htmlStyle(org)}">
${head(req, title, org)}
<body class="app${embedClass(req)}">
  <aside class="sidebar" id="sidebar">
    ${brand(org)}
    <nav class="nav">${nav}</nav>
    ${sidebarFoot(req)}
  </aside>
  <div class="main">
    ${spaceBanner(req, userSpaces(req), currentSpace(req), 'gestion')}
    <header class="topbar">
      <button class="icon-btn mobile-only" type="button" data-toggle-sidebar aria-label="Menu">${icon('menu')}</button>
      ${can(user, 'docs:read')
        ? html`<form class="search" action="/" method="get" role="search">${icon('search')}<input name="q" type="search" placeholder="Rechercher dans les documents…" maxlength="100" aria-label="Rechercher"></form>`
        : html`<div></div>`}
      <div class="topbar-actions">${can(user, 'docs:read') ? html`<a class="btn btn-secondary btn-sm" href="/">${icon('book')}Documents</a>` : ''}</div>
    </header>
    <main class="content">
      ${flashBox(req, res)}
      ${body}
    </main>
  </div>
</body>
</html>`.value;
}

/**
 * Visionneuse : la barre latérale (1/4 de l'écran) contient la liste des documents,
 * la zone principale (3/4) affiche l'aperçu en grand.
 */
export function viewerShell(req: Request, res: Response, title: string, list: unknown, preview: unknown, dataset: Record<string, string>): string {
  const org = settings();
  const user = req.user!;
  const admin = NAV[1].items.filter((i) => can(user, i.perm!));
  return '<!doctype html>' + html`<html lang="fr" style="${htmlStyle(org)}">
${head(req, title, org, ['viewer.js'])}
<body class="app viewer${embedClass(req)}" ${Object.entries(dataset).map(([k, v]) => html` data-${k}="${v}"`)}>
  <aside class="sidebar doc-panel" id="sidebar" aria-label="Liste des documents">
    <div class="brand-row">
      ${brand(org)}
      ${admin.length ? html`<nav class="mini-nav" aria-label="Administration">${admin.map((i) => html`<a class="icon-btn" href="${i.href}" title="${i.label}" aria-label="${i.label}">${icon(i.icon)}</a>`)}</nav>` : ''}
    </div>
    ${flashBox(req, res)}
    ${list}
    ${sidebarFoot(req)}
  </aside>
  ${preview}
</body>
</html>`.value;
}

/** Pages d'authentification (carte centrée). */
export function authPage(req: Request, res: Response, title: string, body: unknown): string {
  const org = settings();
  return '<!doctype html>' + html`<html lang="fr" style="${htmlStyle(org)}">
${head(req, title, org)}
<body class="auth">
  <main class="auth-box">
    <div class="auth-brand"><span class="brand-logo lg">${initials(org.org_name) || 'L'}</span><strong>${org.org_name}</strong></div>
    ${flashBox(req, res)}
    ${body}
  </main>
  <p class="auth-foot">${icon('lock')} Connexion chiffrée · Lectio</p>
</body>
</html>`.value;
}
