import express from 'express';
import cors from 'cors';
import { analyzeEmail } from './analyzer.js';
import { samples } from './samples.js';

const MAX_INPUT = 2 * 1024 * 1024; // 2 MB of email source

export function createApp() {
  const app = express();
  app.use(cors({ origin: process.env.CORS_ORIGIN || 'http://localhost:3000' }));
  app.use(express.json({ limit: '3mb' }));

  app.get('/api/health', (_req, res) => res.json({ status: 'ok' }));

  app.get('/api/samples', (_req, res) => res.json(samples));

  app.post('/api/analyze', (req, res) => {
    const { raw, from, subject, body, replyTo, to } = req.body || {};
    const fields = { raw, from, subject, body, replyTo, to };
    for (const [key, value] of Object.entries(fields)) {
      if (value !== undefined && typeof value !== 'string') {
        return res.status(400).json({ error: `"${key}" must be a string.` });
      }
    }
    if (![raw, body, subject].some((v) => v && v.trim())) {
      return res.status(400).json({ error: 'Provide the raw email source, or at least a subject or body.' });
    }
    if ((raw || '').length + (body || '').length > MAX_INPUT) {
      return res.status(413).json({ error: 'Email is too large (max 2 MB).' });
    }
    try {
      res.json(analyzeEmail(fields));
    } catch (err) {
      console.error(err);
      res.status(500).json({ error: 'Failed to analyze email.' });
    }
  });

  app.use((err, _req, res, _next) => {
    if (err.type === 'entity.too.large') return res.status(413).json({ error: 'Email is too large.' });
    if (err.type === 'entity.parse.failed') return res.status(400).json({ error: 'Invalid JSON body.' });
    console.error(err);
    res.status(500).json({ error: 'Internal server error.' });
  });

  return app;
}
