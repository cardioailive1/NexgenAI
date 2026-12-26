// Scoring for the regression eval suite (evals/cases.json). Pure functions so they are unit-testable.
export function scoreCase(c, { output = '', seconds = 0, error = null } = {}) {
  const fails = [];
  if (error) fails.push(`request failed: ${error}`);
  else {
    if (c.minChars && output.length < c.minChars) fails.push(`output too short (${output.length} < ${c.minChars})`);
    for (const s of c.mustContain || []) if (!output.includes(s)) fails.push(`missing "${s}"`);
    for (const r of c.mustMatch || []) if (!new RegExp(r, 'i').test(output)) fails.push(`does not match /${r}/i`);
    for (const r of c.mustNotMatch || []) if (new RegExp(r, 'i').test(output)) fails.push(`must not match /${r}/i`);
    if (c.maxSeconds && seconds > c.maxSeconds) fails.push(`too slow (${seconds.toFixed(1)}s > ${c.maxSeconds}s)`);
  }
  return { id: c.id, pass: fails.length === 0, fails, seconds };
}

export async function runEvals({ base, key, cases, fetchImpl = fetch }) {
  const results = [];
  for (const c of cases) {
    const t0 = Date.now();
    try {
      const r = await fetchImpl(`${base}/api/v1/run`, {
        method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${key}` },
        body: JSON.stringify({ prompt: c.prompt }),
      });
      const j = await r.json().catch(() => ({}));
      results.push(scoreCase(c, r.ok ? { output: j.output || '', seconds: (Date.now() - t0) / 1000 } : { error: `HTTP ${r.status}`, seconds: (Date.now() - t0) / 1000 }));
    } catch (e) { results.push(scoreCase(c, { error: e.message, seconds: (Date.now() - t0) / 1000 })); }
  }
  return results;
}
