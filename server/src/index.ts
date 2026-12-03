/**
 * CyberShield server entry point.
 * Secure Every Commit. Protect Every Deployment.
 */
import { createApp } from './app';
import { config } from './config';
import { db } from './db';
import { logger } from './logger';

const app = createApp();

const server = app.listen(config.port, config.host, () => {
  const stats = db.stats();
  logger.info('CyberShield Security Center started', {
    url: `http://${config.host}:${config.port}`,
    env: config.nodeEnv,
    database: config.databasePath,
    repos: stats.tables.repositories,
    pullRequests: stats.tables.pull_requests,
    findings: stats.tables.findings,
  });
  if (stats.tables.repositories === 0) {
    logger.info('No data yet — run `npm run seed` to load the CyberShield demo environment.');
  }
});

server.on('error', (err) => {
  logger.error('server failed to start', { error: err.message });
  process.exitCode = 1;
});

function shutdown(signal: string): void {
  logger.info(`received ${signal} — shutting down`);
  server.close(() => {
    db.close();
    process.exit(0);
  });
  setTimeout(() => process.exit(1), 5000).unref();
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('unhandledRejection', (reason) => {
  logger.error('unhandled rejection', { reason: reason instanceof Error ? reason.message : String(reason) });
});
process.on('uncaughtException', (err) => {
  logger.error('uncaught exception', { error: err.message, stack: err.stack?.split('\n')[1] });
});
