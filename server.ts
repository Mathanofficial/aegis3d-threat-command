import 'dotenv/config';
import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { generateRemediationPlaybook } from './server/ai.ts';
import { runLiveDomainRecon } from './server/recon.ts';
import { auditGitHubSupplyChain } from './server/supplychain.ts';
import { getLiveThreatIntelligence, queryOsvLive } from './server/threats.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';

// Simple sliding-window request throttle per client IP for active network probes
const requestBuckets = new Map<string, number[]>();
function checkRateLimit(clientKey: string, limit: number, windowMs: number): boolean {
  const now = Date.now();
  const recent = (requestBuckets.get(clientKey) ?? []).filter((ts) => now - ts < windowMs);
  if (recent.length >= limit) {
    requestBuckets.set(clientKey, recent);
    return false;
  }
  recent.push(now);
  requestBuckets.set(clientKey, recent);
  return true;
}

async function createServer() {
  const app = express();
  app.set('trust proxy', 1);
  app.disable('x-powered-by');
  app.use(express.json({ limit: '512kb' }));

  app.get('/api/health', (_req, res) => {
    res.json({ ok: true, timestamp: new Date().toISOString() });
  });

  app.get('/api/threats/live', async (req, res) => {
    try {
      const force = req.query.force === 'true';
      const data = await getLiveThreatIntelligence(force);
      res.json(data);
    } catch (err) {
      res.status(502).json({
        error: err instanceof Error ? err.message : 'Unable to fetch live threat intelligence.',
      });
    }
  });

  app.post('/api/recon', async (req, res) => {
    const clientIp = req.ip || 'unknown';
    if (!checkRateLimit(`recon:${clientIp}`, 25, 60_000)) {
      res.status(429).json({ error: 'Scan rate limit reached. Wait a few seconds and retry.' });
      return;
    }

    const domain = typeof req.body?.domain === 'string' ? req.body.domain : '';
    if (!domain.trim()) {
      res.status(400).json({ error: 'Domain is required.' });
      return;
    }

    try {
      const report = await runLiveDomainRecon(domain);
      res.json(report);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Domain reconnaissance failed.';
      const status =
        message.includes('Invalid') ||
        message.includes('blocked') ||
        message.includes('restricted') ||
        message.includes('public domain')
          ? 400
          : 502;
      res.status(status).json({ error: message });
    }
  });

  app.post('/api/osv/query', async (req, res) => {
    const packageName = typeof req.body?.packageName === 'string' ? req.body.packageName : '';
    const ecosystem = typeof req.body?.ecosystem === 'string' ? req.body.ecosystem : 'npm';

    try {
      const result = await queryOsvLive(packageName, ecosystem);
      res.json(result);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'OSV vulnerability query failed.';
      const status = message.includes('valid package') || message.includes('Unsupported') ? 400 : 502;
      res.status(status).json({ error: message });
    }
  });

  app.post('/api/supplychain/github', async (req, res) => {
    const clientIp = req.ip || 'unknown';
    if (!checkRateLimit(`supplychain:${clientIp}`, 20, 60_000)) {
      res.status(429).json({ error: 'Supply-chain scan rate limit reached. Please wait a moment.' });
      return;
    }

    const repo = typeof req.body?.repo === 'string' ? req.body.repo : '';
    if (!repo.trim()) {
      res.status(400).json({ error: 'GitHub repository (owner/repo) is required.' });
      return;
    }

    try {
      const audit = await auditGitHubSupplyChain(repo);
      res.json(audit);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'GitHub supply-chain audit failed.';
      const status =
        message.includes('Invalid') ||
        message.includes('owner/repo') ||
        message.includes('Only public') ||
        message.includes('not found')
          ? 400
          : 502;
      res.status(status).json({ error: message });
    }
  });

  app.post('/api/ai/analyze', async (req, res) => {
    const clientIp = req.ip || 'unknown';
    if (!checkRateLimit(`ai:${clientIp}`, 12, 60_000)) {
      res.status(429).json({ error: 'AI analysis rate limit reached. Please wait a moment.' });
      return;
    }

    const mode = req.body?.mode;
    if (mode !== 'recon' && mode !== 'kev' && mode !== 'osv' && mode !== 'supplychain') {
      res.status(400).json({ error: 'Invalid analysis mode.' });
      return;
    }

    try {
      const playbook = await generateRemediationPlaybook({
        mode,
        recon: req.body?.recon,
        kev: req.body?.kev,
        osv: req.body?.osv,
        supplychain: req.body?.supplychain,
      });
      res.json(playbook);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'AI remediation synthesis failed.';
      const status = message.includes('GEMINI_API_KEY') ? 503 : 502;
      res.status(status).json({ error: message });
    }
  });

  if (!IS_PROD) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*splat', (_req, res) => {
      const indexFile = path.join(distDir, 'index.html');
      if (fs.existsSync(indexFile)) {
        res.sendFile(indexFile);
      } else {
        res.status(404).send('Build artifacts not found. Run npm run build first.');
      }
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Aegis3D server listening on http://0.0.0.0:${PORT}`);
  });
}

createServer().catch((err) => {
  console.error('Failed to start Aegis3D server:', err);
  process.exit(1);
});
