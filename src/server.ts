/** Serveur local (développement ou hébergement classique). Sur Vercel, c'est api/index.js qui sert l'application. */
import { config, smtpEnabled, storageRemote } from './config.ts';
import { loadSettings, scalar } from './db/index.ts';
import { migrate } from './db/migrate.ts';
import app, { housekeeping } from './app.ts';

await migrate();
await loadSettings(true);

const safe = (name: string, fn: () => Promise<unknown>) => () => void fn().catch((e) => console.error(`Tâche ${name} :`, e));
setInterval(safe('nettoyage', housekeeping), 15 * 60_000).unref();
setTimeout(safe('démarrage', housekeeping), 5_000).unref();

app.listen(config.port, async () => {
  console.log(`\n  Lectio démarré : ${config.baseUrl}`);
  console.log(`  Environnement : ${config.isProd ? 'production' : 'développement'} · Stockage : ${storageRemote() ? 'Supabase Storage' : 'disque local'} · SMTP : ${smtpEnabled() ? 'actif' : 'désactivé'}`);
  if (!(await scalar('SELECT COUNT(*) FROM lectio.users'))) console.log('  Aucun utilisateur : lancez `npm run create-admin -- vous@exemple.fr "Prénom Nom"` (ou `npm run seed` pour une démonstration).');
  console.log('');
});
