/**
 * CyberShield demo fixtures — realistic repositories with deliberately
 * vulnerable pull requests. The demo seed runs the REAL scan engine over
 * this code, so every finding in the demo dashboard comes from actual
 * rule matches, taint analysis and AI analysis.
 */
import type { FileScanInput } from '../types';

export interface DemoFileFixture {
  path: string;
  content: string;
  /** Line numbers (1-based) added/changed by the pull request. */
  changed: number[];
}

export interface DemoPullFixture {
  number: number;
  title: string;
  author: string;
  state: 'open' | 'closed' | 'merged';
  headRef: string;
  baseRef: string;
  headSha: string;
  baseSha: string;
  url: string;
  daysAgo: number;
  files: DemoFileFixture[];
}

export interface DemoRepoFixture {
  fullName: string;
  name: string;
  owner: string;
  description: string;
  defaultBranch: string;
  language: string;
  isPrivate: boolean;
  pulls: DemoPullFixture[];
}

// ── acme/payments-api ───────────────────────────────────────────────────────

const WEBHOOKS_TS = `import express from 'express';
import Stripe from 'stripe';
import { pool } from '../db';

const apiKey = 'sk_demo_51H8xGzLaKeYb3n2PzqR7vWm9T4cKd8QfLs6XyZaBcDeFgHiJkLmNoPqRsTuVwXyZ01234567890';
const stripe = new Stripe(apiKey);

export const router = express.Router();

router.post('/webhooks/stripe', async (req, res) => {
  const event = stripe.webhooks.constructEvent(req.body, req.headers['stripe-signature'], apiKey);

  if (event.type === 'payment_intent.succeeded') {
    const customerId = event.data.object.customer;
    const rows = await pool.query("SELECT * FROM payments WHERE customer_id = '" + req.body.customer_id + "'");
    await notifyPartner(req);
  }

  res.json({ received: true });
});

function notifyPartner(req: any) {
  const { exec } = require('node:child_process');
  exec('curl -s -o /dev/null ' + req.body.callback_url + ' -d ok', () => {});
}
`;

const AUTH_TS = `import jwt from 'jsonwebtoken';
import { JWT_SECRET } from '../config';

export function requireAuth(req: any, res: any, next: any) {
  const header = req.headers.authorization || '';
  const token = header.replace('Bearer ', '');
  const payload = jwt.verify(token, JWT_SECRET);
  req.user = payload;
  next();
}

export function issueSession(res: any, userId: string) {
  const token = jwt.sign({ sub: userId }, JWT_SECRET, { expiresIn: '7d' });
  res.cookie('session', token, { maxAge: 7 * 24 * 3600 * 1000 });
}
`;

const CONFIG_TS = `export const config = {
  port: Number(process.env.PORT ?? 3000),
  databaseUrl: 'postgres://payments_app:Pr0dShadow99@db.internal.payments.acme:5432/payments',
  jwtTtl: '7d',
};
`;

const TOKENS_TS = `export function createResetToken(): string {
  return Math.random().toString(36).slice(2) + Math.random().toString(36).slice(2);
}
`;

// ── acme/customer-portal ────────────────────────────────────────────────────

const PROFILE_JSX = `import React from 'react';
import { api } from '../api';

export function Profile({ user }) {
  const ref = React.useRef(null);

  React.useEffect(() => {
    api.get('/me').then((me) => {
      localStorage.setItem('authToken', me.token);
      ref.current.innerHTML = '<b>' + me.name + '</b>';
      console.log('profile loaded', me.email, me.password);
    });
  }, []);

  const resetToken = Math.random().toString(36);

  return <div ref={ref} className="profile" />;
}
`;

const API_JS = `const API_ENDPOINT = 'http://api.internal.acme-customer-portal.svc:8080';

export async function get(path) {
  const res = await fetch(API_ENDPOINT + path);
  return res.json();
}
`;

const SESSION_JS = `export function saveSession(token) {
  sessionStorage.setItem('session', token);
}

const sessionSecret = 'keyboard cat';
export const sign = (payload) => require('jsonwebtoken').sign(payload, sessionSecret);
`;

// ── acme/data-platform ──────────────────────────────────────────────────────

const EXPORT_PY = `import pickle
import yaml
import hashlib
import os


def handle_message(message: bytes) -> object:
    payload = pickle.loads(message)
    return payload


def load_config(stream):
    return yaml.load(stream)


def archive(name: str) -> None:
    os.system('tar -czf /tmp/' + name + '.tar.gz ./data')


def hash_password(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()


aws_access_key_id = 'AKIA4Q7X2Z9K1M6N8P3R5'
AWS_SECRET_ACCESS_KEY = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCY9xQ2mN4pL8vT'
`;

const SETTINGS_PY = `import os

DEBUG = True
SECRET_KEY = 'changeme'
DATABASE_URL = 'postgres://exporter:Ex0rtPass9@warehouse.internal:5432/analytics'
ALLOWED_HOSTS = ['*']
SESSION_COOKIE_SECURE = False
`;

// ── acme/infrastructure ─────────────────────────────────────────────────────

const DOCKERFILE = `FROM node:latest
WORKDIR /app
ARG NPM_TOKEN=npm_0123456789abcdef0123456789abcdef0123
COPY package*.json ./
RUN npm ci --quiet && npm run build
RUN chmod 777 /app/data
COPY . .
EXPOSE 8080
CMD ["node", "dist/server.js"]
`;

const CI_YML = `name: CI
on:
  pull_request_target:
    types: [opened, synchronize]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - run: echo "publish token \${{ secrets.NPM_TOKEN }}"
      - run: curl -fsSL https://get.acme-corp.example/install.sh | sh
      - run: docker run --privileged acme/runner:latest
`;

const DEPLOY_YAML = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: payments-api
spec:
  replicas: 3
  template:
    spec:
      containers:
        - name: api
          image: acme/payments-api:2.4.1
          securityContext:
            privileged: true
          env:
            - name: DB_PASSWORD
              value: "Pr0dP@ssw0rd!"
`;

const STORAGE_TF = `resource "aws_s3_bucket" "exports" {
  bucket = "acme-customer-exports"
}

resource "aws_s3_bucket_acl" "exports" {
  bucket = aws_s3_bucket.exports.id
  acl    = "public-read"
}
`;

// ── acme/secure-service (clean) ─────────────────────────────────────────────

const SERVICE_GO = `package auth

import (
	"crypto/hex"
	"crypto/rand"
	"errors"

	"golang.org/x/crypto/bcrypt"
)

var ErrInvalidCredentials = errors.New("invalid credentials")

type Service struct {
	users UserRepository
}

func (s *Service) Login(email, password string) (string, error) {
	user, err := s.users.FindByEmail(email)
	if err != nil {
		return "", ErrInvalidCredentials
	}
	if bcrypt.CompareHashAndPassword(user.PasswordHash, []byte(password)) != nil {
		return "", ErrInvalidCredentials
	}
	return newSessionID()
}

func newSessionID() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
`;

const all = (...lines: number[]): number[] => lines;

export const DEMO_REPOS: DemoRepoFixture[] = [
  {
    fullName: 'acme/payments-api',
    name: 'payments-api',
    owner: 'acme',
    description: 'Payment processing API — Stripe webhooks, invoicing and settlement.',
    defaultBranch: 'main',
    language: 'TypeScript',
    isPrivate: true,
    pulls: [
      {
        number: 142,
        title: 'Add Stripe webhook handler with partner callbacks',
        author: 'maya-chen',
        state: 'open',
        headRef: 'feature/stripe-webhooks',
        baseRef: 'main',
        headSha: 'a41f9c2e7b6d0138f5a2c9e4b7d1063928af5c11',
        baseSha: '77be0142ac93d5f1062b7e88a1c3d4590be21f6a',
        url: 'https://github.com/acme/payments-api/pull/142',
        daysAgo: 2,
        files: [
          {
            path: 'src/routes/webhooks.ts',
            content: WEBHOOKS_TS,
            changed: all(5, 14, 15, 16, 22, 23, 24),
          },
          { path: 'src/middleware/auth.ts', content: AUTH_TS, changed: all(7, 13, 14) },
          { path: 'src/config.ts', content: CONFIG_TS, changed: all(3) },
        ],
      },
      {
        number: 139,
        title: 'Fix invoice rounding and add password reset tokens',
        author: 't-okafor',
        state: 'merged',
        headRef: 'fix/invoice-rounding',
        baseRef: 'main',
        headSha: 'c93a71fe20b8d4a65f0c1e93b7d2a84015cc6e7b',
        baseSha: '10de94a7c6b3f50821ad7e4c9b60f31827ae5d02',
        url: 'https://github.com/acme/payments-api/pull/139',
        daysAgo: 14,
        files: [{ path: 'src/utils/tokens.ts', content: TOKENS_TS, changed: all(1, 2) }],
      },
    ],
  },
  {
    fullName: 'acme/customer-portal',
    name: 'customer-portal',
    owner: 'acme',
    description: 'React customer portal for account, billing and profile management.',
    defaultBranch: 'main',
    language: 'JavaScript',
    isPrivate: false,
    pulls: [
      {
        number: 87,
        title: 'Improve profile rendering and session persistence',
        author: 'j-silva',
        state: 'open',
        headRef: 'feat/profile-polish',
        baseRef: 'main',
        headSha: '5d2b8107ce4a93f6012db7c8e5a3f9140cb27d6e',
        baseSha: 'ba71c04e2f8d96a35017be4c2d8f30195ae67b12',
        url: 'https://github.com/acme/customer-portal/pull/87',
        daysAgo: 6,
        files: [
          { path: 'src/components/Profile.jsx', content: PROFILE_JSX, changed: all(9, 10, 11, 15) },
          { path: 'src/api.js', content: API_JS, changed: all(1) },
          { path: 'src/auth/session.js', content: SESSION_JS, changed: all(2, 5) },
        ],
      },
    ],
  },
  {
    fullName: 'acme/data-platform',
    name: 'data-platform',
    owner: 'acme',
    description: 'Batch export, warehouse loaders and internal analytics jobs.',
    defaultBranch: 'trunk',
    language: 'Python',
    isPrivate: true,
    pulls: [
      {
        number: 56,
        title: 'Add async export job for warehouse delivery',
        author: 'r-petrov',
        state: 'open',
        headRef: 'feature/export-job',
        baseRef: 'trunk',
        headSha: 'e18c04b7da2950f6318ca75b4d0e92f6138ab5cd',
        baseSha: '2f60d1937be4a85c014fd6297a3be5014cd89f72',
        url: 'https://github.com/acme/data-platform/pull/56',
        daysAgo: 9,
        files: [
          { path: 'jobs/export.py', content: EXPORT_PY, changed: all(8, 13, 17, 21, 24, 25) },
          { path: 'config/settings.py', content: SETTINGS_PY, changed: all(3, 4, 5, 6, 7) },
        ],
      },
    ],
  },
  {
    fullName: 'acme/infrastructure',
    name: 'infrastructure',
    owner: 'acme',
    description: 'Container images, CI pipelines and Kubernetes manifests for all Acme services.',
    defaultBranch: 'main',
    language: 'YAML',
    isPrivate: true,
    pulls: [
      {
        number: 31,
        title: 'Harden deployment manifests and pipeline permissions',
        author: 'k-osei',
        state: 'open',
        headRef: 'chore/manifest-updates',
        baseRef: 'main',
        headSha: '9f31ad60b2ce781504fbda62c7e10938bd45f2a7',
        baseSha: '41c8e507fa93b6201d5ec8470b1f6ad3920ce85b',
        url: 'https://github.com/acme/infrastructure/pull/31',
        daysAgo: 1,
        files: [
          { path: 'docker/payments-api/Dockerfile', content: DOCKERFILE, changed: all(1, 2, 3, 4, 5, 6, 7, 8, 9) },
          { path: '.github/workflows/ci.yml', content: CI_YML, changed: all(3, 9, 10, 11, 12, 13, 14) },
          { path: 'k8s/payments-api/deployment.yaml', content: DEPLOY_YAML, changed: all(13, 15, 16) },
          { path: 'infra/storage.tf', content: STORAGE_TF, changed: all(5, 6, 7) },
        ],
      },
    ],
  },
  {
    fullName: 'acme/secure-service',
    name: 'secure-service',
    owner: 'acme',
    description: 'Reference implementation of secure session handling (clean-room).',
    defaultBranch: 'main',
    language: 'Go',
    isPrivate: false,
    pulls: [
      {
        number: 12,
        title: 'Add session authentication with Argon-ready credential checks',
        author: 'a-nakamura',
        state: 'merged',
        headRef: 'feat/session-auth',
        baseRef: 'main',
        headSha: '3c7e0a915db46f28071ea95c6b3fd0248917ce5a',
        baseSha: 'f50b1c83ea7604d2913bc8f570ae61d42930bf11',
        url: 'https://github.com/acme/secure-service/pull/12',
        daysAgo: 11,
        files: [{ path: 'internal/auth/service.go', content: SERVICE_GO, changed: all(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33) }],
      },
    ],
  },
];

/** Look up demo files for a pull request (used by the scan pipeline). */
export function loadDemoFiles(repoFullName: string, prNumber: number): FileScanInput[] {
  const repo = DEMO_REPOS.find((r) => r.fullName === repoFullName);
  const pr = repo?.pulls.find((p) => p.number === prNumber);
  if (!pr) return [];
  return pr.files.map((f) => ({
    path: f.path,
    content: f.content,
    changedLines: [...f.changed],
    added: false,
  }));
}

export function findDemoPull(repoFullName: string, prNumber: number): DemoPullFixture | undefined {
  return DEMO_REPOS.find((r) => r.fullName === repoFullName)?.pulls.find((p) => p.number === prNumber);
}
