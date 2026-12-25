// Tests de la ligne de commande dans les deux langues (français par défaut, anglais).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { executer } from '../src/cli.js';
import { MSG, choisirLangue } from '../src/i18n.js';

const racine = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const MAINTENANT = new Date('2026-10-24T12:00:00Z');

function projet() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cra-test-'));
  fs.cpSync(path.join(racine, 'demo'), path.join(tmp, 'demo'), { recursive: true });
  return { tmp, cwd: path.join(tmp, 'demo', 'passerelle-atelier') };
}

async function cra(cwd, args, env = {}) {
  const sortie = []; const erreurs = [];
  const avant = { ...process.env };
  Object.assign(process.env, env);
  try {
    const code = await executer(args, { cwd, maintenant: MAINTENANT, sortie: { ecrire: (s) => sortie.push(s), erreur: (s) => erreurs.push(s) } });
    return { code, out: sortie.join('\n'), err: erreurs.join('\n') };
  } finally {
    for (const k of Object.keys(env)) { if (avant[k] === undefined) delete process.env[k]; else process.env[k] = avant[k]; }
  }
}

const HORS_LIGNE_FR = ['scan', '--hors-ligne', '../base-osv', '--kev', '../kev-extrait.json'];
const HORS_LIGNE_EN = ['scan', '--offline', '../base-osv', '--kev', '../kev-extrait.json'];

test('français par défaut : sortie inchangée', async () => {
  const { cwd } = projet();
  let r = await cra(cwd, ['sbom']);
  assert.equal(r.code, 0);
  assert.match(r.out, /^SBOM : 74 composants depuis 2 verrou\(s\) et 1 SBOM importée\(s\)/);
  r = await cra(cwd, HORS_LIGNE_FR);
  assert.match(r.out, /^Analyse : 74 composants, 37 vulnérabilité\(s\), 37 constat\(s\), dont 2 exploité\(s\) activement ; 37 sans décision\./);
  r = await cra(cwd, ['verifier']);
  assert.equal(r.code, 1);
  assert.match(r.out, /^BLOQUANT  /m);
  assert.match(r.out, /Garde-fou CRA : 17 point\(s\) bloquant\(s\)\./);
  r = await cra(cwd, ['aide']);
  assert.match(r.out, /^consigne-cra .* \(édition libre, MIT\)/);
});

test('anglais avec --lang en : commandes, options et messages', async () => {
  const { cwd } = projet();
  let r = await cra(cwd, ['sbom', '--lang', 'en']);
  assert.match(r.out, /^SBOM: 74 components from 2 lockfile\(s\) and 1 imported SBOM\(s\)/);
  r = await cra(cwd, [...HORS_LIGNE_EN, '--lang', 'en']);
  assert.match(r.out, /^Scan: 74 components, 37 vulnerabilities/);
  r = await cra(cwd, ['check', '--lang=en']);
  assert.equal(r.code, 1);
  assert.match(r.out, /^BLOCKING  /m);
  assert.match(r.out, /CRA gate: 17 blocking issue\(s\)\./);
  assert.match(r.out, /\(critical\) has no decision/);
  assert.doesNotMatch(r.out, /BLOQUANT|décision|constat/);
  r = await cra(cwd, ['help'], { CRA_LANG: 'en' });
  assert.match(r.out, /\(free edition, MIT\)/);
  assert.match(r.out, /--threshold/);
});

test('anglais via CRA_LANG, valeurs de statut anglaises et seuil anglais', async () => {
  const { cwd } = projet();
  const env = { CRA_LANG: 'en' };
  await cra(cwd, ['sbom'], env);
  await cra(cwd, HORS_LIGNE_EN, env);
  let r = await cra(cwd, ['triage', 'GHSA-jfh8-c2jp-5v3q', '--status', 'affected'], env);
  assert.equal(r.code, 2);
  assert.match(r.err, /requires --response or --detail/);
  r = await cra(cwd, ['triage', 'GHSA-jfh8-c2jp-5v3q', '--status', 'affected', '--response', 'update', '--detail', 'Upgrade planned'], env);
  assert.equal(r.code, 0);
  assert.match(r.out, /^Decision recorded: GHSA-jfh8-c2jp-5v3q → affected/);
  r = await cra(cwd, ['triage', 'GHSA-xvch-5gv4-984h', '--status', 'false_positive', '--detail', 'Not used'], env);
  assert.equal(r.code, 0);
  r = await cra(cwd, ['check', '--threshold', 'critical', '--format', 'text'], env);
  assert.equal(r.code, 1);
  r = await cra(cwd, ['check', '--threshold', 'bogus'], env);
  assert.equal(r.code, 2);
  assert.match(r.err, /^Error: unknown threshold "bogus"/);
});

test('les statuts enregistrés restent des identifiants français stables, quelle que soit la langue', async () => {
  const { cwd } = projet();
  await cra(cwd, ['sbom']);
  await cra(cwd, HORS_LIGNE_FR);
  await cra(cwd, ['triage', 'GHSA-xvch-5gv4-984h', '--status', 'false_positive', '--detail', 'x', '--lang', 'en']);
  const registre = JSON.parse(fs.readFileSync(path.join(cwd, 'cra', 'triage.json'), 'utf8'));
  assert.equal(Object.values(registre.decisions)[0].statut, 'faux_positif');
});

test('les exports VEX suivent la langue demandée', async () => {
  const { cwd } = projet();
  await cra(cwd, ['sbom']);
  await cra(cwd, HORS_LIGNE_FR);
  await cra(cwd, ['vex', '--lang', 'en']);
  const en = fs.readFileSync(path.join(cwd, 'cra-sortie', 'vex.cdx.json'), 'utf8');
  assert.match(en, /Not analysed yet\./);
  await cra(cwd, ['vex']);
  const fr = fs.readFileSync(path.join(cwd, 'cra-sortie', 'vex.cdx.json'), 'utf8');
  assert.match(fr, /Pas encore analysée\./);
});

test('init crée un modèle dans la langue demandée', async () => {
  for (const [lang, attendu] of [['fr', 'À compléter'], ['en', 'To complete']]) {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cra-init-'));
    const r = await cra(tmp, ['init', '--lang', lang]);
    assert.equal(r.code, 0);
    assert.match(fs.readFileSync(path.join(tmp, 'cra.config.json'), 'utf8'), new RegExp(attendu));
  }
});

test('langue inconnue : erreur, code 2, et commande inconnue ou de l\'édition complète', async () => {
  const { cwd } = projet();
  let r = await cra(cwd, ['sbom', '--lang', 'xx']);
  assert.equal(r.code, 2);
  assert.match(r.err, /--lang/);
  r = await cra(cwd, ['incident', '--lang', 'en']);
  assert.equal(r.code, 2);
  assert.match(r.err, /complete edition/);
  r = await cra(cwd, ['bogus', '--lang', 'en']);
  assert.match(r.err, /^Unknown command: bogus/);
});

test('la langue est rétablie après chaque appel (pas de fuite entre appels)', async () => {
  const { cwd } = projet();
  await cra(cwd, ['sbom', '--lang', 'en']);
  const r = await cra(cwd, ['sbom']);
  assert.match(r.out, /^SBOM : /);
});

test('catalogues de messages : mêmes clés et mêmes paramètres en français et en anglais', () => {
  const fr = Object.keys(MSG.fr).sort();
  const en = Object.keys(MSG.en).sort();
  assert.deepEqual(en, fr);
  const sonde = new Proxy({}, { get: (_, k) => (k === 'age' ? 1 : k === 'n' ? 2 : 'x') });
  for (const k of fr) {
    for (const l of ['fr', 'en']) {
      const v = MSG[l][k];
      const s = typeof v === 'function' ? v(sonde) : v;
      assert.equal(typeof s, 'string', `${l}:${k}`);
      assert.ok(s.length > 0, `${l}:${k}`);
    }
  }
  choisirLangue('fr');
});

test('base vide ou ancienne : « non contrôlé » dans les deux langues, et le garde-fou bloque', async () => {
  const { tmp, cwd } = projet();
  fs.mkdirSync(path.join(tmp, 'demo', 'vide'));
  await cra(cwd, ['sbom']);
  let r = await cra(cwd, ['scan', '--hors-ligne', '../vide', '--sans-kev']);
  assert.match(r.out, /0 constat\(s\), exploitation active non contrôlée/);
  assert.match(r.err, /Non contrôlé : 74 composant\(s\) sur 74.*L'absence de constat ne prouve rien/);
  r = await cra(cwd, ['verifier']);
  assert.equal(r.code, 1);
  assert.match(r.out, /BLOQUANT {2}Vulnérabilités : Non contrôlé/);
  r = await cra(cwd, ['scan', '--offline', '../vide', '--no-kev', '--lang', 'en']);
  assert.match(r.err, /Not checked: 74 of 74 component\(s\) not checked/);
  assert.doesNotMatch(r.err + r.out, /contrôl|composant/);
  const tard = [];
  await executer(['scan', '--hors-ligne', '../base-osv', '--kev', '../kev-extrait.json'], { cwd, maintenant: new Date('2027-03-01T00:00:00Z'), sortie: { ecrire() {}, erreur: (x) => tard.push(x) } });
  assert.match(tard.join('\n'), /Non contrôlé \(base du 23\/10\/2026\) : base de plus de 30 jours/);
  r = await cra(cwd, HORS_LIGNE_FR);
  assert.match(r.out, /Contrôlé \(base du 23\/10\/2026\)/);
});
