import express, { type NextFunction, type Request, type Response } from 'express';
import fs from 'fs';
import multer from 'multer';
import path from 'path';
import { registerAuthRoutes } from './server/authRoutes.ts';
import { startPendingStateCleanup } from './server/cache/pendingState.ts';
import { IS_PROD, PORT, SERVER_HMAC_SECRET } from './server/config.ts';
import { createRequireWorkspaceAuth } from './server/middleware/auth.ts';
import { apiCompressionMiddleware } from './server/middleware/httpOptimization.ts';
import { registerKeysAndLogsRoutes } from './server/routes/keysAndLogsRoutes.ts';
import { registerLoaderRoutes } from './server/routes/loaderRoutes.ts';
import { registerObfuscateRoutes } from './server/routes/obfuscateRoutes.ts';
import { registerScriptsRoutes } from './server/routes/scriptsRoutes.ts';
import { MAX_UPLOAD_BYTES, flushStorageSync } from './server/storage.ts';

async function startServer(): Promise<void> {
  const app = express();
  app.set('trust proxy', 1);
  app.disable('x-powered-by');

  startPendingStateCleanup();

  // Global compression (Brotli / Gzip) for API & SPA responses
  app.use(apiCompressionMiddleware);

  // Support up to 40 MB pasted scripts + JSON metadata
  app.use(express.json({ limit: '42mb' }));

  const upload = multer({
    storage: multer.memoryStorage(),
    limits: {
      fileSize: MAX_UPLOAD_BYTES,
      files: 1,
    },
  });

  const requireWorkspaceAuth = createRequireWorkspaceAuth(SERVER_HMAC_SECRET);

  // Modular Route Registrations
  registerAuthRoutes(app, SERVER_HMAC_SECRET, requireWorkspaceAuth);
  registerScriptsRoutes(app, requireWorkspaceAuth, upload);
  registerKeysAndLogsRoutes(app, requireWorkspaceAuth);
  registerObfuscateRoutes(app, requireWorkspaceAuth, upload);
  registerLoaderRoutes(app);

  // Ensure unmatched /api/* and Express errors ALWAYS return JSON (never Vite/Express HTML)
  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'API endpoint not found' });
  });

  app.use('/api', (err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    const errObj = err as { status?: number; type?: string; message?: string };
    const status = typeof errObj?.status === 'number' ? errObj.status : 500;
    if (errObj?.type === 'entity.too.large') {
      res.status(413).json({ error: 'Request payload too large. Use chunked upload up to 40 MB.' });
      return;
    }
    res.status(status).json({
      error: errObj?.message || 'Internal server error',
    });
  });

  // Frontend middleware / static serving with immutable asset caching in production
  if (!IS_PROD) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    const assetsDir = path.resolve(distDir, 'assets');
    if (fs.existsSync(assetsDir)) {
      app.use(
        '/assets',
        express.static(assetsDir, {
          maxAge: '1y',
          immutable: true,
        })
      );
    }
    app.use(
      express.static(distDir, {
        maxAge: '1h',
      })
    );
    app.get('*', (req, res, next) => {
      if (req.path.startsWith('/api/') || req.path.startsWith('/loader/')) {
        next();
        return;
      }
      const indexFile = path.resolve(distDir, 'index.html');
      if (fs.existsSync(indexFile)) {
        res.setHeader('Cache-Control', 'no-cache');
        res.sendFile(indexFile);
      } else {
        res.status(404).send('Build output not found');
      }
    });
  }

  const httpServer = app.listen(PORT, '0.0.0.0', () => {
    console.log(`Keystone Lua server listening on http://0.0.0.0:${PORT}`);
  });
  httpServer.keepAliveTimeout = 65_000;
  httpServer.headersTimeout = 66_000;
  httpServer.requestTimeout = 300_000;

  const gracefulShutdown = () => {
    try {
      flushStorageSync();
    } catch {
      // Ignore flush errors on exit
    }
    httpServer.close(() => {
      process.exit(0);
    });
    setTimeout(() => process.exit(0), 2_000).unref();
  };

  process.once('SIGINT', gracefulShutdown);
  process.once('SIGTERM', gracefulShutdown);
  process.once('beforeExit', () => {
    try {
      flushStorageSync();
    } catch {
      // Ignore
    }
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
