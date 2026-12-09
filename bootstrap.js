// Runs first on Cloudflare: copies the settings (variables and secrets) into process.env.
// The database address comes from ONE of these (checked in this order, and only when a request is handled):
//   1) a Hyperdrive binding named HYPERDRIVE (optional)
//   2) DATABASE_URL (a Neon connection string), or DB_HOST + DB_USER + DB_PASSWORD (+ DB_NAME, default neondb)
import { env } from 'cloudflare:workers';
for (const [k, v] of Object.entries(env)) if (typeof v === 'string') process.env[k] = v;
const e = process.env;
// Workers do not allow reading the Hyperdrive address while the file loads, so it is read later, per request.
globalThis.__hyperdriveUrl = () => (env.HYPERDRIVE ? env.HYPERDRIVE.connectionString : null);
if (!e.DATABASE_URL) {
  if (e.DB_HOST && e.DB_USER && e.DB_PASSWORD) {
    e.DATABASE_URL = 'postgresql://' + encodeURIComponent(e.DB_USER) + ':' + encodeURIComponent(e.DB_PASSWORD) + '@' + e.DB_HOST + '/' + (e.DB_NAME || 'neondb') + '?sslmode=require';
  } else if (env.HYPERDRIVE) {
    e.DATABASE_URL = 'postgresql://hyperdrive.invalid/placeholder'; // only so start-up passes; the real address is read per request
  }
}
