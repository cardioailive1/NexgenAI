// Regression evals against a running NexGen AI (staging before each release).
//   BASE_URL=https://your-staging.onrender.com EVAL_API_KEY=nxk_... npm run eval
// Each case costs one run on the key owner's plan. Exits 1 if any case fails.
import { readFileSync } from 'node:fs';
import { runEvals } from '../server/evals.js';

const base = (process.env.BASE_URL || '').replace(/\/$/, '');
const key = process.env.EVAL_API_KEY;
if (!base || !key) { console.error('Set BASE_URL and EVAL_API_KEY (create a key in the app: API button).'); process.exit(2); }
const cases = JSON.parse(readFileSync(new URL('../evals/cases.json', import.meta.url), 'utf8'));
const results = await runEvals({ base, key, cases });
for (const r of results) console.log(`${r.pass ? 'PASS' : 'FAIL'}  ${r.id}  (${r.seconds.toFixed(1)}s)${r.pass ? '' : '\n      - ' + r.fails.join('\n      - ')}`);
const failed = results.filter((r) => !r.pass).length;
console.log(`\n${results.length - failed}/${results.length} passed`);
process.exit(failed ? 1 : 0);
