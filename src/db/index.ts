import postgres from 'postgres';
import { AsyncLocalStorage } from 'node:async_hooks';
import { config } from '../config.ts';

/**
 * Accès PostgreSQL (Supabase). Les requêtes s'écrivent avec des « ? » positionnels,
 * convertis en $1, $2… Toutes les tables sont dans le schéma « lectio » (noms qualifiés).
 */
const local = /@(localhost|127\.0\.0\.1)[:/]/.test(config.databaseUrl);

export const sql = postgres(config.databaseUrl, {
  prepare: false,                       // compatible avec le pooler Supabase (mode transaction)
  max: Number(process.env.DATABASE_POOL_MAX) || (process.env.VERCEL ? 3 : 10),
  // Base locale (PGlite, une seule connexion) : on garde la connexion ouverte
  idle_timeout: local ? 0 : 20,
  max_lifetime: local ? null : 30 * 60,
  connect_timeout: 15,
  ssl: local ? false : 'require',
  onnotice: () => {},
  types: {
    // bigint / numeric (COUNT, SUM, identifiants) -> nombre JavaScript
    num: { to: 1700, from: [20, 1700], serialize: (x: number) => String(x), parse: (x: string) => Number(x) },
  },
});

type Param = string | number | boolean | null | undefined | Buffer;
type Store = { tx?: postgres.TransactionSql; user?: string };
const ctx = new AsyncLocalStorage<Store>();

/** Exécute fn dans un contexte de requête (utilisateur courant pour l'historique). */
export const withContext = <T>(fn: () => T): T => ctx.run({}, fn);
export function setContextUser(label: string | undefined): void {
  const s = ctx.getStore();
  if (s) s.user = label;
}

const cache = new Map<string, string>();
/** Convertit les « ? » (hors chaînes littérales) en paramètres $n. */
function toPg(q: string): string {
  let out = cache.get(q);
  if (out !== undefined) return out;
  let n = 0;
  let inStr = false;
  out = '';
  for (const ch of q) {
    if (ch === "'") inStr = !inStr;
    out += ch === '?' && !inStr ? `$${++n}` : ch;
  }
  cache.set(q, out);
  return out;
}

const norm = (params: Param[]) =>
  params.map((p) => (p === undefined ? null : typeof p === 'boolean' ? (p ? 1 : 0) : p)) as postgres.ParameterOrJSON<never>[];

/**
 * Coupure réseau (pooler qui ferme une connexion inactive, redémarrage de la base…) :
 * une lecture est rejouée une fois ; une écriture seulement si la connexion n'a pas pu s'établir.
 */
const CONNECT_ERRORS = new Set(['ECONNREFUSED', 'CONNECT_TIMEOUT', 'ENOTFOUND', 'EAI_AGAIN']);
const DROP_ERRORS = new Set([...CONNECT_ERRORS, 'ECONNRESET', 'EPIPE', 'CONNECTION_CLOSED', 'CONNECTION_ENDED', 'CONNECTION_DESTROYED']);
const isRead = (q: string) => /^\s*(select|with)\b/i.test(q) && !/\b(insert|update|delete)\b/i.test(q);

/** Démarrage (migrations) : jusqu'à `attempts` essais espacés tant que la base est injoignable. */
export async function whenReachable<T>(fn: () => Promise<T>, attempts = 6): Promise<T> {
  for (let i = 1; ; i++) {
    try {
      return await fn();
    } catch (err) {
      const code = (err as { code?: string }).code ?? '';
      if (i >= attempts || !DROP_ERRORS.has(code)) throw err;
      console.warn(`  Base de données injoignable (${code}), nouvel essai dans ${i} s…`);
      await new Promise((r) => setTimeout(r, i * 1000));
    }
  }
}

async function withRetry<T>(q: string, fn: () => Promise<T>): Promise<T> {
  try {
    return await fn();
  } catch (err) {
    const code = (err as { code?: string }).code ?? '';
    if (!(isRead(q) ? DROP_ERRORS : CONNECT_ERRORS).has(code)) throw err;
    await new Promise((r) => setTimeout(r, 150));
    return fn();
  }
}

// Version des données de cette instance : change à chaque écriture métier
// (hors sessions, limites de débit et journaux, écrits à chaque connexion ou page).
let dataVersion = 0;
const NOISE_WRITE = /^\s*(?:insert\s+into|update|delete\s+from)\s+"?(?:\w+\.)?(?:sessions|rate_limits|audit_log|login_attempts)\b/i;
function noteWrite(q: string): void {
  if (/^\s*(?:insert|update|delete)\b/i.test(q) && !NOISE_WRITE.test(q)) dataVersion++;
}

const memo = new Map<string, { at: number; version: number; value: Promise<unknown> }>();
/**
 * Lecture coûteuse (tableau de bord…) gardée quelques secondes sur cette instance.
 * Recalculée dès qu'une écriture métier a lieu sur cette instance, ou à expiration du délai.
 */
export function cached<T>(key: string, ttlMs: number, fn: () => Promise<T>): Promise<T> {
  const hit = memo.get(key);
  if (hit && hit.version === dataVersion && Date.now() - hit.at < ttlMs) return hit.value as Promise<T>;
  const value = fn();
  const entry = { at: Date.now(), version: dataVersion, value };
  memo.set(key, entry);
  value.catch(() => { if (memo.get(key) === entry) memo.delete(key); });
  if (memo.size > 500) memo.delete(memo.keys().next().value!);
  return value;
}

/**
 * Exécute des lectures l'une après l'autre et renvoie leurs résultats dans l'ordre.
 * Jamais en parallèle : sur le pooler Supabase, des requêtes simultanées d'une même page sont déjà restées bloquées.
 */
export async function inSequence<T extends readonly (() => Promise<unknown>)[]>(...steps: T): Promise<{ -readonly [K in keyof T]: Awaited<ReturnType<T[K]>> }> {
  const out: unknown[] = [];
  for (const step of steps) out.push(await step());
  return out as { -readonly [K in keyof T]: Awaited<ReturnType<T[K]>> };
}

async function exec(q: string, params: Param[]): Promise<postgres.RowList<postgres.Row[]>> {
  noteWrite(q);
  const store = ctx.getStore();
  const text = toPg(q);
  const p = norm(params);
  if (store?.tx) return store.tx.unsafe(text, p);
  if (store?.user && /^\s*(insert|update|delete)/i.test(q)) {
    // Écriture hors transaction : on renseigne l'utilisateur pour la table data_history
    return withRetry(q, () => sql.begin(async (t) => {
      await t`select set_config('lectio.user', ${store.user!}, true)`;
      return t.unsafe(text, p);
    }) as Promise<postgres.RowList<postgres.Row[]>>);
  }
  return withRetry(q, () => sql.unsafe(text, p) as unknown as Promise<postgres.RowList<postgres.Row[]>>);
}

export async function all<T = Record<string, any>>(q: string, ...params: Param[]): Promise<T[]> {
  return [...(await exec(q, params))] as T[];
}

export async function get<T = Record<string, any>>(q: string, ...params: Param[]): Promise<T | undefined> {
  return (await exec(q, params))[0] as T | undefined;
}

export async function run(q: string, ...params: Param[]): Promise<{ changes: number; id: number }> {
  const isInsert = /^\s*insert/i.test(q) && !/returning/i.test(q);
  const rows = await exec(isInsert ? `${q} RETURNING *` : q, params);
  return { changes: rows.count, id: Number((rows[0] as { id?: number } | undefined)?.id ?? 0) };
}

export async function scalar<T = number>(q: string, ...params: Param[]): Promise<T> {
  const row = (await exec(q, params))[0];
  return (row ? Object.values(row)[0] : null) as T;
}

/** Transaction (imbriquable via SAVEPOINT). */
export async function tx<T>(fn: () => Promise<T>): Promise<T> {
  const store = ctx.getStore() ?? {};
  if (store.tx) return store.tx.savepoint(() => ctx.run({ ...store }, fn)) as Promise<T>;
  return sql.begin(async (t) => {
    if (store.user) await t`select set_config('lectio.user', ${store.user}, true)`;
    return ctx.run({ ...store, tx: t }, fn);
  }) as Promise<T>;
}

// ---------------------------------------------------------------------------
// Paramètres (cache de 30 s par instance : plusieurs instances sur Vercel)
// ---------------------------------------------------------------------------
export const DEFAULT_SETTINGS: Record<string, string> = {
  org_name: 'Lectio',
  org_subtitle: 'Documents Pages',
  org_color: '#4f46e5',
  enforce_2fa: '0',
  cat_show_all: '1',
  cat_show_none: '1',
  cat_show_manage: '1',
};

let current: Record<string, string> = { ...DEFAULT_SETTINGS };

// Cache par instance : relu au plus toutes les 30 s (et aussitôt après un enregistrement sur cette instance).
// Avant : une requête SQL à chaque page, pour tous les visiteurs.
const SETTINGS_TTL_MS = 30_000;
let settingsAt = 0;
let settingsLoading: Promise<void> | null = null;

export async function loadSettings(force = false): Promise<void> {
  if (!force && Date.now() - settingsAt < SETTINGS_TTL_MS) return;
  settingsLoading ??= (async () => {
    try {
      const rows = await all<{ key: string; value: string }>('SELECT key, value FROM lectio.settings');
      current = { ...DEFAULT_SETTINGS, ...Object.fromEntries(rows.map((r) => [r.key, r.value])) };
      settingsAt = Date.now();
    } finally {
      settingsLoading = null;
    }
  })();
  return settingsLoading;
}

export const setting = (key: string): string => current[key] ?? DEFAULT_SETTINGS[key] ?? '';
export const settings = (): Record<string, string> => ({ ...current });

export async function setSetting(key: string, value: string): Promise<void> {
  await run('INSERT INTO lectio.settings (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value', key, value);
  current[key] = value;
}
