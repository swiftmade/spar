import { NestFactory } from '@nestjs/core';
import type { NestExpressApplication } from '@nestjs/platform-express';
import cookieParser from 'cookie-parser';
import express, { type NextFunction, type Request, type Response } from 'express';
import { AppModule } from './app.module.js';
import type { Config } from './config.js';
import { HostsService } from './hosts/hosts.service.js';

const WEBHOOK_PATH = '/api/github/webhook';

/**
 * Browsers cannot send a cross-site JSON request without a CORS preflight, which spar never allows.
 * Requiring JSON on every state-changing request therefore blocks CSRF from forms on other sites.
 * Requests carrying GitHub's signature header are exempt: an HTML form cannot set that header, and the
 * webhook handler verifies the signature itself.
 */
function requireJson(req: Request, res: Response, next: NextFunction) {
  const mutating = !['GET', 'HEAD', 'OPTIONS'].includes(req.method);
  if (mutating && !req.headers['x-hub-signature-256'] && !req.is('application/json')) {
    res.status(415).json({ message: 'Send requests as application/json' });
    return;
  }
  next();
}

const AGENT_REPORT_PATH = '/api/agent/report';

export async function createApp(
  config: Config,
  logger: Array<'log' | 'warn' | 'error'> | false = ['log', 'warn', 'error'],
): Promise<NestExpressApplication> {
  const app = await NestFactory.create<NestExpressApplication>(AppModule.forRoot(config), { bodyParser: false, logger });
  // The webhook gets its body as raw bytes: its handler verifies the signature over them before parsing
  // any JSON, and installation events can list thousands of repositories. Everything else gets express's
  // default JSON parser and its 100 kB limit.
  app.use(WEBHOOK_PATH, (req: Request, res: Response, next: NextFunction) => {
    // Turn away anything that is not even shaped like a GitHub delivery before buffering its body.
    if (req.method === 'POST' && (!req.headers['x-hub-signature-256'] || !req.headers['x-github-event'])) {
      res.status(401).json({ message: 'Bad webhook signature' });
      return;
    }
    next();
  });
  app.use(WEBHOOK_PATH, express.raw({ type: () => true, limit: '25mb' }));
  // Agent reports list every vulnerable OS package, so they get a larger limit: only once the key is known
  // to belong to a host, before any of the body is read.
  const hosts = app.get(HostsService);
  app.use(AGENT_REPORT_PATH, (req: Request, res: Response, next: NextFunction) => {
    const id = req.method === 'POST' ? hosts.hostForAuthorization(req.headers.authorization) : null;
    if (req.method === 'POST' && id === null) {
      res.status(401).json({ message: 'Unknown agent key. Get the current key from the server’s page in spar.' });
      return;
    }
    res.locals.hostId = id;
    next();
  });
  app.use(AGENT_REPORT_PATH, express.json({ limit: '20mb' }));
  app.use(express.json());
  app.use(cookieParser());
  app.use(requireJson);
  app.enableShutdownHooks();
  return app;
}
