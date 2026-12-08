
import './bootstrap.js';
import { httpServerHandler } from 'cloudflare:node';
import server from './server.js';

server.app.listen(8080);

export default httpServerHandler({ port: 8080 });
