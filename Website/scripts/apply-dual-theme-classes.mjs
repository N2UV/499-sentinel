/**
 * Add Tailwind light + dark: pairs for theme toggle.
 * (?<![\\w:]) skips variant prefixes like dark:, placeholder:, focus:, etc.
 */
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const srcRoot = path.join(__dirname, '..', 'src');

const SKIP_FILES = new Set([
  'ThemeContext.jsx',
  'main.jsx',
  'api.js',
  'mockUsers.js',
  'dashboardRefresh.js',
  'storage.js',
]);

const TEXT_PAIRS = [
  ['text-slate-400', 'text-slate-600 dark:text-slate-400'],
  ['text-slate-300', 'text-slate-700 dark:text-slate-300'],
  ['text-slate-200', 'text-slate-800 dark:text-slate-200'],
  ['text-slate-100', 'text-slate-900 dark:text-slate-100'],
  ['text-slate-500', 'text-slate-600 dark:text-slate-500'],
];

const OTHER = [
  [/(?<![\w:])border-white\/5\b/g, 'border-slate-200/90 dark:border-white/5'],
  [/(?<![\w:])border-white\/10\b/g, 'border-slate-200 dark:border-white/10'],
  [/(?<![\w:])bg-base-900\/95\b/g, 'bg-white/95 dark:bg-base-900/95'],
  [/(?<![\w:])bg-base-900\/80\b/g, 'bg-white/95 dark:bg-base-900/80'],
  [/(?<![\w:])bg-base-900\/70\b/g, 'bg-white/90 dark:bg-base-900/70'],
  [/(?<![\w:])bg-base-900\/60\b/g, 'bg-white/92 dark:bg-base-900/60'],
  [/(?<![\w:])bg-base-850\/60\b/g, 'bg-slate-100 dark:bg-base-850/60'],
  [/(?<![\w:])hover:bg-white\/5\b/g, 'hover:bg-slate-200/70 dark:hover:bg-white/5'],
  [/(?<![\w:])hover:border-white\/10\b/g, 'hover:border-slate-300 dark:hover:border-white/10'],
  [/(?<![\w:])ring-white\/10\b/g, 'ring-slate-200 dark:ring-white/10'],
  [/(?<![\w:])divide-white\/5\b/g, 'divide-slate-200/90 dark:divide-white/5'],
];

function walk(dir, out = []) {
  for (const name of fs.readdirSync(dir)) {
    const p = path.join(dir, name);
    const st = fs.statSync(p);
    if (st.isDirectory()) walk(p, out);
    else if (/\.(jsx|js)$/.test(name)) out.push(p);
  }
  return out;
}

function processFile(filePath) {
  const base = path.basename(filePath);
  if (SKIP_FILES.has(base)) return false;
  let s = fs.readFileSync(filePath, 'utf8');
  const orig = s;

  for (const [from, to] of TEXT_PAIRS) {
    const re = new RegExp(`(?<![\\w:])${from}\\b`, 'g');
    s = s.replace(re, to);
  }
  for (const [re, to] of OTHER) {
    s = s.replace(re, to);
  }

  if (s !== orig) {
    fs.writeFileSync(filePath, s, 'utf8');
    return true;
  }
  return false;
}

const files = walk(srcRoot);
let n = 0;
for (const f of files) {
  if (processFile(f)) {
    console.log('updated', path.relative(srcRoot, f));
    n++;
  }
}
console.log('done,', n, 'files changed');
