import type { Request, Response } from 'express';
import { config } from '../config.ts';
import { all, scalar } from '../db/index.ts';
import { rateLimited } from './auth.ts';

/**
 * Comptes supprimés sur le portail : leur copie dans cette application est ANONYMISÉE (compte gardé
 * pour l'historique, vidé de toute donnée personnelle et fermé) par la fonction SQL effacer_compte_portail
 * (supabase/migrations/0006_anonymisation_rgpd.sql).
 *
 * Le portail ne garde, pour chaque compte supprimé, que l'empreinte SHA-256 de son adresse e-mail
 * (180 jours). L'application lit cette liste avec sa clé secrète PORTAL_DELETION_KEY, puis efface
 * ses comptes créés AVANT cette suppression dont l'adresse a la même empreinte (un compte recréé ensuite
 * avec la même adresse, après une nouvelle inscription au portail, n'est pas touché). Lecture :
 *  - chaque nuit (tâche /taches/quotidiennes) : rattrape tout ce qui aurait été manqué ;
 *  - aussitôt après une suppression : le portail appelle POST /sso/suppression-portail.
 * Les deux sont sans risque : seul le portail, avec la clé de l'app, décide de ce qui est effacé.
 */
const DELETION_KEY = (process.env.PORTAL_DELETION_KEY || '').trim();

export const portalDeletionsEnabled = (): boolean =>
  Boolean(config.portal.supabaseUrl && config.portal.supabaseKey && DELETION_KEY);

/** Comptes supprimés sur le portail : empreinte SHA-256 de l'e-mail en minuscules et date de suppression. */
async function deletedOnPortal(): Promise<{ hash: string; at: string }[]> {
  const key = config.portal.supabaseKey;
  const headers: Record<string, string> = { apikey: key, 'Content-Type': 'application/json', Accept: 'application/json' };
  // Ancienne clé « anon » (jeton JWT) : à envoyer aussi en Authorization ; une clé sb_publishable_… s'en passe
  if (/^[\w-]+\.[\w-]+\.[\w-]+$/.test(key)) headers.Authorization = `Bearer ${key}`;
  const res = await fetch(`${config.portal.supabaseUrl}/rest/v1/rpc/comptes_supprimes_pour_app`, {
    method: 'POST',
    headers,
    body: JSON.stringify({ p_app: config.portal.appCode, p_cle: DELETION_KEY }),
    signal: AbortSignal.timeout(8000),
  });
  if (!res.ok) {
    const hint = res.status === 401 || res.status === 403 ? ' : vérifiez PORTAL_DELETION_KEY et PORTAL_APP_CODE' : '';
    throw new Error(`Portail : réponse ${res.status} à la lecture des comptes supprimés${hint}`);
  }
  const rows = (await res.json()) as { email_sha256?: unknown; supprime_le?: unknown }[];
  return rows.flatMap((r) => {
    const hash = String(r.email_sha256 ?? '');
    const at = new Date(String(r.supprime_le ?? ''));
    // Même format que les colonnes created_at de l'application : « AAAA-MM-JJ HH:MM:SS » en UTC
    return /^[0-9a-f]{64}$/.test(hash) && !Number.isNaN(at.getTime())
      ? [{ hash, at: at.toISOString().slice(0, 19).replace('T', ' ') }]
      : [];
  });
}

/** Efface les comptes supprimés sur le portail. Renvoie le nombre de comptes traités ici. */
export async function syncPortalDeletions(): Promise<{ erased: number } | { disabled: true }> {
  if (!portalDeletionsEnabled()) return { disabled: true };
  const deleted = await deletedOnPortal();
  if (!deleted.length) return { erased: 0 };
  // Seuls les comptes créés ici avant la suppression sur le portail sont concernés
  const users = await all<{ id: number }>(
    `SELECT DISTINCT u.id FROM lectio.users u
       JOIN unnest(string_to_array(?, ','), string_to_array(?, ',')) AS d(h, at)
         ON d.h = encode(sha256(convert_to(lower(u.email), 'UTF8')), 'hex')
      WHERE u.created_at <= d.at`,
    deleted.map((d) => d.hash).join(','),
    deleted.map((d) => d.at).join(','),
  );
  for (const u of users) {
    await scalar('SELECT lectio.effacer_compte_portail(?)', u.id);
  }
  if (users.length) console.log(`[portail] ${users.length} compte(s) supprimé(s) sur le portail anonymisé(s) ici`);
  return { erased: users.length };
}

/**
 * POST /sso/suppression-portail : le portail signale qu'un compte vient d'être supprimé.
 * Aucune donnée n'est reçue ni renvoyée (réponse vide) ; l'appel déclenche seulement la lecture ci-dessus.
 */
export async function portalDeletionSignal(req: Request, res: Response): Promise<void> {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Cross-Origin-Resource-Policy', 'cross-origin'); // appel venant du portail (autre adresse)
  try {
    if (portalDeletionsEnabled()
        && !(await rateLimited(`portal-deletions:${req.ip}`, 10, 15 * 60_000))
        && !(await rateLimited('portal-deletions', 200, 3600_000))) {
      await syncPortalDeletions();
    }
  } catch (e) {
    console.error('[portail] effacement des comptes supprimés', (e as Error).message);
  }
  res.status(204).end();
}
