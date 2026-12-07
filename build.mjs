import fs from 'node:fs';
import path from 'node:path';
import * as esbuild from 'esbuild';

const extRoot = path.resolve('extension');
const distRoot = path.resolve('dist');

fs.rmSync(distRoot, { recursive: true, force: true });
fs.mkdirSync(distRoot, { recursive: true });

// 1. Bundle each Chrome extension entry point separately so MV3 contexts stay isolated.
await esbuild.build({
  entryPoints: {
    'src/background/service-worker': path.join(extRoot, 'src/background/service-worker.js'),
    'src/sidepanel/sidepanel': path.join(extRoot, 'src/sidepanel/sidepanel.js'),
    'src/content/page-events': path.join(extRoot, 'src/content/page-events.js'),
    'src/content/main-probes': path.join(extRoot, 'src/content/main-probes.js'),
    'src/report/print': path.join(extRoot, 'src/report/print.js'),
  },
  outdir: distRoot,
  bundle: true,
  format: 'esm',
  target: ['chrome120'],
  sourcemap: true,
});

// 2. Copy static extension files (manifest, HTML, CSS, icons, JSON data) into dist/.
const filesToCopy = [
  'manifest.json',
  'src/sidepanel/index.html',
  'src/sidepanel/sidepanel.css',
  'src/report/print.html',
  'src/data/trackers.json',
  'src/data/remediation.json',
  'icons/icon-16.png',
  'icons/icon-48.png',
  'icons/icon-128.png',
];

for (const relPath of filesToCopy) {
  const src = path.join(extRoot, relPath);
  const dest = path.join(distRoot, relPath);
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.copyFileSync(src, dest);
}

console.log('Built LEAKLENS extension into dist/');
