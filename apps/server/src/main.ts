import 'reflect-metadata';
import { Logger } from '@nestjs/common';
import { createApp } from './bootstrap.js';
import { loadConfig } from './config.js';

const log = new Logger('spar');

let config;
try {
  config = loadConfig();
} catch (e) {
  console.error((e as Error).message);
  process.exit(1);
}

const app = await createApp(config);
await app.listen(config.port, '0.0.0.0');
log.log(`spar is listening on port ${config.port}, reachable at ${config.url}`);
if (!config.publiclyReachable) {
  log.warn('SPAR_URL is not reachable from the internet, so spar polls GitHub instead of receiving webhooks (override with SPAR_WEBHOOKS=on).');
}
