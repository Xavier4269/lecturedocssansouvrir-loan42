/**
 * Vercel BotID : vérifie que la connexion et la demande de mot de passe oublié viennent d'un vrai navigateur.
 *
 * - Actif seulement sur Vercel, qui sert le script de défi (les réécritures sont dans vercel.json).
 *   En local et dans les tests, rien ne change : les formulaires sont envoyés normalement.
 * - Niveau « basic » (gratuit) imposé ici et côté navigateur : pas d'analyse approfondie facturée.
 * - Les formulaires classiques ne portent pas la preuve BotID : public/botid.js les envoie en fetch.
 * - Si le service BotID ne répond pas, la demande passe (la limite de tentatives reste active) :
 *   une panne de Vercel ne doit pas bloquer toutes les connexions.
 * - BOTID_DISABLED=1 désactive tout (puis redéployer).
 */
import type { NextFunction, Request, Response } from 'express';
import { checkBotId } from 'botid/server';

/** Routes protégées : la même liste est envoyée au script du navigateur. */
export const BOTID_ROUTES = [
  { path: '/connexion', method: 'POST', advancedOptions: { checkLevel: 'basic' } },
  { path: '/mot-de-passe-oublie', method: 'POST', advancedOptions: { checkLevel: 'basic' } },
] as const;

export const botidEnabled = Boolean(process.env.VERCEL) && !/^(1|true|oui)$/i.test(process.env.BOTID_DISABLED ?? '');

/** Balise du script navigateur, à placer dans le <head> (vide hors Vercel). */
export function botidScriptTag(): string {
  if (!botidEnabled) return '';
  const routes = JSON.stringify(BOTID_ROUTES).replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;');
  return `<script src="/static/botid.js?v=1" data-routes="${routes}" defer></script>`;
}

const REFUSED = `<!doctype html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow"><title>Vérification impossible</title>
<link rel="stylesheet" href="/static/app.css"></head>
<body><main class="container">
<h1>Vérification impossible</h1>
<p>Nous n'avons pas pu vérifier que cette demande vient d'un navigateur. Activez JavaScript, rechargez la page et réessayez.</p>
<p><a href="/connexion">Retour à la connexion</a></p>
</main></body></html>`;

/** Middleware des routes de BOTID_ROUTES : refuse les robots, laisse passer le reste. */
export async function requireHuman(req: Request, res: Response, next: NextFunction): Promise<void> {
  // Envoi fait par public/botid.js : une redirection devient un en-tête lu par le script
  // (une redirection suivie par fetch consommerait le message flash de la page suivante).
  if (req.get('x-botid-form') === '1') {
    res.redirect = ((a: string | number, b?: string | number) => {
      const url = res.location(typeof a === 'number' ? String(b) : a).get('Location') ?? '/';
      res.removeHeader('Location');
      res.status(200).setHeader('X-Botid-Location', url);
      res.end();
    }) as unknown as Response['redirect'];
  }
  if (!botidEnabled) return next();
  try {
    const verdict = await checkBotId({ advancedOptions: { checkLevel: 'basic', headers: req.headers } });
    if (!verdict.isBot) return next();
  } catch (err) {
    console.error('BotID indisponible : demande acceptée sans vérification', err);
    return next();
  }
  console.warn(`BotID : ${req.method} ${req.path} refusé (robot ou navigateur sans JavaScript)`);
  res.status(403).type('html').send(REFUSED);
}
