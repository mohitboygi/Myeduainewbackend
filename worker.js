// Cloudflare Worker entry: runs the Express app (server.js) on Workers.
// Every route, including /api/mcq..., is answered by Express (server.js).
import './bootstrap.js'; // must stay first: copies Worker variables into process.env
import { httpServerHandler } from 'cloudflare:node';
import server from './server.js';

// Database tables are already created (run `node migrate.js` once from a computer if the database is new),
// so startup() is not called here.
server.app.listen(8080);

const expressHandler = httpServerHandler({ port: 8080 });

export default {
  async fetch(request, env, ctx) {
    return expressHandler.fetch(request, env, ctx);
  },
};
