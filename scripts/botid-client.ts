// Copie le module navigateur de Vercel BotID dans public/ (lancé par « npm install », voir postinstall) :
// les pages le chargent tel quel, sans outil de build. Le fichier copié n'est pas versionné.
import { copyFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';

const require = createRequire(import.meta.url);
const source = require.resolve('botid/client/core').replace(/index\.js$/, 'index.mjs');
const target = path.resolve(import.meta.dirname, '..', 'public', 'botid-client.mjs');
copyFileSync(source, target);
