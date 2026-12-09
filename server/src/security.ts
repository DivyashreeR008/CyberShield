/**
 * HTTP security policy for the CyberShield server: the CORS allow-list and
 * the security headers (Helmet + Permissions-Policy).
 *
 * Kept separate from the app factory so the policy can be tested for every
 * environment without reloading the process-wide configuration.
 */
import type { RequestHandler } from 'express';
import cors, { type CorsOptions } from 'cors';
import helmet from 'helmet';
import type { ServerConfig } from './config';

/** Origins of the Vite dev server, allowed by default outside production. */
export const DEV_ORIGINS: readonly string[] = ['http://localhost:5173', 'http://127.0.0.1:5173'];

/** Browser features the Security Center never uses. */
export const PERMISSIONS_POLICY = [
  'accelerometer=()',
  'camera=()',
  'geolocation=()',
  'gyroscope=()',
  'magnetometer=()',
  'microphone=()',
  'payment=()',
  'usb=()',
].join(', ');

export interface ParsedOrigins {
  origins: string[];
  /** Entries that were dropped, with the reason (for a startup warning). */
  rejected: { value: string; reason: string }[];
}

/**
 * Parse a comma-separated `CORS_ORIGINS` value into normalised origins
 * (`scheme://host[:port]`, no path or trailing slash).
 * Wildcards and anything that is not an http(s) origin are rejected, so a
 * misconfiguration can never turn the policy back into "allow everything".
 */
export function parseCorsOrigins(raw: string): ParsedOrigins {
  const origins: string[] = [];
  const rejected: ParsedOrigins['rejected'] = [];
  for (const part of raw.split(',')) {
    const value = part.trim();
    if (!value) continue;
    if (value.includes('*')) {
      rejected.push({ value, reason: 'wildcards are not allowed' });
      continue;
    }
    let url: URL;
    try {
      url = new URL(value);
    } catch {
      rejected.push({ value, reason: 'not a valid URL' });
      continue;
    }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') {
      rejected.push({ value, reason: 'only http and https origins are allowed' });
      continue;
    }
    if (!origins.includes(url.origin)) origins.push(url.origin);
  }
  return { origins, rejected };
}

/**
 * Effective allow-list: `CORS_ORIGINS` when set, otherwise the Vite dev
 * server outside production and nothing (same-origin only) in production.
 */
export function resolveCorsOrigins(raw: string, nodeEnv: ServerConfig['nodeEnv']): ParsedOrigins {
  if (raw.trim() === '') {
    return { origins: nodeEnv === 'production' ? [] : [...DEV_ORIGINS], rejected: [] };
  }
  return parseCorsOrigins(raw);
}

export function corsOptions(allowedOrigins: readonly string[]): CorsOptions {
  const allowed = new Set(allowedOrigins);
  return {
    // Only listed origins get `Access-Control-Allow-Origin` (echoing that exact
    // origin). Same-origin requests and unknown origins get no CORS headers, so
    // browsers block cross-origin reads from anywhere else.
    origin: (origin, callback) => callback(null, origin !== undefined && allowed.has(origin)),
    methods: ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'],
    allowedHeaders: ['Content-Type', 'Authorization'],
    credentials: false,
    maxAge: 600,
  };
}

export interface SecurityOptions {
  nodeEnv: ServerConfig['nodeEnv'];
  corsOrigins: readonly string[];
}

/** Middleware stack applying the security headers and the CORS policy. */
export function securityMiddleware({ nodeEnv, corsOrigins }: SecurityOptions): RequestHandler[] {
  const production = nodeEnv === 'production';
  return [
    helmet({
      contentSecurityPolicy: {
        useDefaults: false,
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'"],
          // The built SPA ships one external stylesheet; React `style` props are
          // applied through the CSSOM, which CSP does not restrict.
          styleSrc: ["'self'"],
          // `data:` covers the inline SVG favicon.
          imgSrc: ["'self'", 'data:'],
          fontSrc: ["'self'", 'data:'],
          connectSrc: ["'self'"],
          objectSrc: ["'none'"],
          baseUri: ["'self'"],
          formAction: ["'self'"],
          frameAncestors: ["'none'"],
          // No `upgrade-insecure-requests`: the production build is also served
          // over plain HTTP on a local port (`npm start`).
        },
      },
      crossOriginResourcePolicy: { policy: 'same-origin' },
      frameguard: { action: 'deny' },
      referrerPolicy: { policy: 'no-referrer' },
      // Browsers ignore HSTS over plain HTTP; only send it in production.
      strictTransportSecurity: production ? { maxAge: 31_536_000, includeSubDomains: true } : false,
    }),
    (req, res, next) => {
      res.setHeader('Permissions-Policy', PERMISSIONS_POLICY);
      next();
    },
    cors(corsOptions(corsOrigins)),
  ];
}
