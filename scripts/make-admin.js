// Usage: npm run make-admin -- someone@example.com
// Promotes an existing account to admin. Run it where DATABASE_URL is set
// (e.g. the Render service Shell).
import { loadConfig } from '../server/config.js';
import { createPool, migrate } from '../server/db.js';

const email = (process.argv[2] || '').trim().toLowerCase();
if (!email.includes('@')) {
  console.error('Usage: npm run make-admin -- someone@example.com');
  process.exit(1);
}
const cfg = loadConfig();
if (!cfg.databaseUrl) { console.error('DATABASE_URL is not set.'); process.exit(1); }

const pool = createPool(cfg);
await migrate(pool, { info() {} });
const r = await pool.query(`update users set role = 'admin', status = 'active' where email = $1 returning email`, [email]);
console.log(r.rowCount ? `✓ ${email} is now an admin.` : `No account found for ${email}. Sign up first, then run this again.`);
await pool.end();
process.exit(r.rowCount ? 0 : 2);
