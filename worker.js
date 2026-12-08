
import './bootstrap.js';
import { httpServerHandler } from 'cloudflare:node';
import server from './server.js';

const handler = httpServerHandler({ port: 8080 });

export default {
  fetch(request, env, ctx) {
    return handler.fetch(request, env, ctx);
  }
};
