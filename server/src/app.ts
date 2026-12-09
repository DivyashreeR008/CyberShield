/**
 * CyberShield Express application factory.
 * Serves the REST API, the GitHub webhook endpoint and (in production)
 * the built CyberShield Security Center single-page app.
 */
import * as fs from 'node:fs';
import * as path from 'node:path';
import express, { type Express, type NextFunction, type Request, type Response } from 'express';
import { rateLimit } from 'express-rate-limit';
import { config } from './config';
import { logger } from './logger';
import { securityMiddleware } from './security';
import { apiRouter } from './routes/api';
import { webhookRouter } from './routes/webhooks';

export function createApp(): Express {
  const app = express();

  app.disable('x-powered-by');
  app.set('trust proxy', 1);

  for (const { value, reason } of config.corsOriginsRejected) {
    logger.warn('ignoring CORS_ORIGINS entry', { value, reason });
  }
  app.use(securityMiddleware({ nodeEnv: config.nodeEnv, corsOrigins: config.corsOrigins }));
  app.use(
    rateLimit({
      windowMs: 60_000,
      limit: config.nodeEnv === 'test' ? 10_000 : 1_200,
      standardHeaders: 'draft-7',
      legacyHeaders: false,
      handler: (req, res) => {
        res.status(429).json({ error: 'Too many requests — slow down.' });
      },
    }),
  );

  // Webhooks need the raw body for HMAC verification → mount before json parser.
  app.use('/api/webhooks', webhookRouter);

  app.use(express.json({ limit: '4mb' }));
  app.use(express.urlencoded({ extended: false }));

  // Request logging (skip static assets).
  app.use((req, res, next) => {
    if (req.path.startsWith('/api/')) {
      const start = Date.now();
      res.on('finish', () => {
        logger.debug('http', {
          method: req.method,
          path: req.path,
          status: res.statusCode,
          ms: Date.now() - start,
        });
      });
    }
    next();
  });

  app.use('/api', apiRouter);

  // Unknown API routes.
  app.use('/api', (req, res) => {
    res.status(404).json({ error: `Unknown endpoint: ${req.method} ${req.path}` });
  });

  // Serve the built CyberShield Security Center (production / single-port mode).
  if (fs.existsSync(config.clientDist)) {
    app.use(
      express.static(config.clientDist, {
        index: false,
        maxAge: config.nodeEnv === 'production' ? '1h' : 0,
        setHeaders: (res, filePath) => {
          if (filePath.endsWith('.html')) res.setHeader('cache-control', 'no-cache');
        },
      }),
    );
    app.use((req: Request, res: Response, next: NextFunction) => {
      if (req.method !== 'GET' && req.method !== 'HEAD') return next();
      res.sendFile(path.join(config.clientDist, 'index.html'), (err) => {
        if (err) next(err);
      });
    });
  } else {
    app.get('/', (req, res) => {
      res
        .status(200)
        .type('text/plain')
        .send(
          'CyberShield API is running.\n' +
            'The Security Center UI is not built yet — run `npm run build` or use `npm run dev` for the Vite dev server.\n',
        );
    });
  }

  // Central error handler — always JSON for API paths.
  app.use((err: unknown, req: Request, res: Response, _next: NextFunction) => {
    const message = err instanceof Error ? err.message : String(err);
    logger.error('request failed', { method: req.method, path: req.path, error: message });
    if (res.headersSent) return;
    if (req.path.startsWith('/api/')) {
      res.status(500).json({ error: message });
    } else {
      res.status(500).send('Internal Server Error');
    }
  });

  return app;
}

export default createApp;
