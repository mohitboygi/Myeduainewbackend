// One place that opens database connections.
// Node (your own server, migrate.js): a normal connection pool.
// Cloudflare Workers: a connection cannot be shared between requests, so every query opens a short connection.
//   - Hyperdrive binding present  -> normal pg connection through Hyperdrive
//   - Neon address (neon.tech)    -> Neon's serverless driver (works from Workers with only a user and password)
//   - anything else               -> normal pg connection
const { Pool, Client } = require('pg');
const isWorker = typeof navigator !== 'undefined' && navigator.userAgent === 'Cloudflare-Workers';
const cleanUrl = (u) => { try { const x = new URL(u); x.searchParams.delete('channel_binding'); return x.toString(); } catch (e) { return u; } };
module.exports = (url) => {
  if (!isWorker) return new Pool({ connectionString: url, ssl: /localhost|127\.0\.0\.1/.test(url || '') ? false : { rejectUnauthorized: false } });
  const open = async () => {
    const hd = typeof globalThis.__hyperdriveUrl === 'function' ? globalThis.__hyperdriveUrl() : null; // read per request, never while the file loads
    if (hd) { const c = new Client({ connectionString: hd }); await c.connect(); return c; }
    const target = cleanUrl(url);
    let host = '';
    try { host = new URL(target).hostname; } catch (e) { /* keep empty */ }
    if (/neon\.tech$/.test(host)) {
      const { Client: NeonClient } = require('@neondatabase/serverless');
      const c = new NeonClient({ connectionString: target });
      await c.connect();
      return c;
    }
    const c = new Client({ connectionString: target });
    await c.connect();
    return c;
  };
  return {
    async query(text, params) { const c = await open(); try { return await c.query(text, params); } finally { Promise.resolve(c.end()).catch(() => {}); } },
    async connect() { const c = await open(); const end = c.end.bind(c); c.release = () => { Promise.resolve(end()).catch(() => {}); }; return c; },
    end() { return Promise.resolve(); },
  };
};
module.exports.isWorker = isWorker;
