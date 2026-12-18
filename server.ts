import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import {
  analyzeSms,
  GCC_COMPILE_COMMAND,
  MAX_SMS_LEN,
  parseCliOutput,
} from './src/utils/scamshield.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const C_SOURCE_PATH = path.resolve(__dirname, 'scamshield.c');
const C_BINARY_PATH = '/tmp/scamshield_linux';
const PORT = Number(process.env.PORT || 3000);

function compileCBinary(): boolean {
  if (!fs.existsSync(C_SOURCE_PATH)) return false;
  try {
    execFileSync('gcc', ['-O2', '-Wall', '-Wextra', '-std=c11', C_SOURCE_PATH, '-o', C_BINARY_PATH], {
      stdio: 'pipe',
      timeout: 10_000,
    });
    return fs.existsSync(C_BINARY_PATH);
  } catch {
    return false;
  }
}

function runCBinary(sanitizedMessage: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const child = spawn(C_BINARY_PATH, [], { stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    let settled = false;

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        child.kill('SIGKILL');
        reject(new Error('C analyzer timed out'));
      }
    }, 2000);

    child.stdout.on('data', (chunk: Buffer) => {
      stdout += chunk.toString('utf8');
    });
    child.stderr.on('data', (chunk: Buffer) => {
      stderr += chunk.toString('utf8');
    });
    child.on('error', (err) => {
      clearTimeout(timer);
      if (!settled) {
        settled = true;
        reject(err);
      }
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      if (!settled) {
        settled = true;
        if (code === 0 && stdout.length > 0) {
          resolve(stdout);
        } else {
          reject(new Error(stderr || `C binary exited with code ${code}`));
        }
      }
    });

    child.stdin.write(`${sanitizedMessage}\nquit\n`);
    child.stdin.end();
  });
}

async function startServer() {
  let binaryReady = compileCBinary();
  const app = express();
  app.use(express.json({ limit: '16kb' }));

  app.post('/api/analyze', async (req, res) => {
    const raw = typeof req.body?.message === 'string' ? req.body.message : '';
    const sanitized = raw.replace(/[\r\n]+/g, ' ').trim();

    if (!sanitized) {
      res.status(400).json({ error: 'Please enter or paste an SMS message to analyze.' });
      return;
    }

    if (sanitized.length >= MAX_SMS_LEN) {
      res.status(400).json({
        error: `Message exceeds ${MAX_SMS_LEN - 1} characters (fixed C buffer limit).`,
      });
      return;
    }

    if (!binaryReady) {
      binaryReady = compileCBinary();
    }

    if (binaryReady) {
      try {
        const stdout = await runCBinary(sanitized);
        const result = parseCliOutput(sanitized, stdout);
        res.json(result);
        return;
      } catch {
        // Fall back to identical TypeScript analyzer if C execution fails
      }
    }

    res.json(analyzeSms(sanitized));
  });

  app.get('/api/source', (_req, res) => {
    let source = '';
    try {
      source = fs.readFileSync(C_SOURCE_PATH, 'utf8');
    } catch {
      source = '// scamshield.c not found on disk';
    }
    res.json({
      source,
      gccCommand: GCC_COMPILE_COMMAND,
      binaryReady,
      platform: process.platform,
    });
  });

  if (process.env.NODE_ENV === 'production') {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('/{*splat}', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`ScamShield server running on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start ScamShield server:', err);
  process.exit(1);
});
