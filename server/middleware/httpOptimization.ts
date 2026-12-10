import type { NextFunction, Request, Response } from 'express';
import zlib from 'zlib';
import { PORT } from '../config.ts';

const MIN_COMPRESS_BYTES = 1024;
const ASYNC_COMPRESS_THRESHOLD = 256 * 1024;

export function getRequestOrigin(req: Request): string {
  const protoHeader = (req.headers['x-forwarded-proto'] as string | undefined) || req.protocol || 'http';
  const proto = protoHeader.split(',')[0].trim();
  const hostHeader =
    (req.headers['x-forwarded-host'] as string | undefined) ||
    req.headers.host ||
    `localhost:${PORT}`;
  const host = hostHeader.split(',')[0].trim();
  return `${proto}://${host}`;
}

export function isBrowserRequest(req: Request): boolean {
  if (req.query.simulate === 'lua') return false;
  if (req.query.protected_loop !== undefined || req.query.browser === '1') {
    return true;
  }

  // Explicit Roblox / Lua executor headers always bypass Layer 1 browser block
  if (
    req.headers['x-lua-bootstrap'] ||
    req.headers['roblox-id'] ||
    req.headers['syn-fingerprint'] ||
    req.headers['exploit-guid'] ||
    req.headers['krnl-hwid'] ||
    req.headers['delta-fingerprint'] ||
    req.headers['wave-fingerprint'] ||
    req.headers['codex-fingerprint']
  ) {
    return false;
  }

  const accept = String(req.headers.accept || '').toLowerCase();
  const ua = String(req.headers['user-agent'] || '').toLowerCase();
  const secFetchDest = String(req.headers['sec-fetch-dest'] || '').toLowerCase();
  const secFetchMode = String(req.headers['sec-fetch-mode'] || '').toLowerCase();

  // Real browser document/iframe navigations send Sec-Fetch navigation headers
  if (
    secFetchDest === 'document' ||
    secFetchDest === 'iframe' ||
    secFetchMode === 'navigate'
  ) {
    return true;
  }

  // Roblox / executor User-Agents always bypass Layer 1 even if WinInet/OkHttp includes text/html in Accept
  if (
    ua.includes('roblox') ||
    ua.includes('wininet') ||
    ua.includes('synapse') ||
    ua.includes('krnl') ||
    ua.includes('fluxus') ||
    ua.includes('solara') ||
    ua.includes('wave') ||
    ua.includes('delta') ||
    ua.includes('codex') ||
    ua.includes('hydrogen') ||
    ua.includes('arceus') ||
    ua.includes('xeno') ||
    ua.includes('swift') ||
    ua.includes('awp') ||
    ua.includes('zenith') ||
    ua.includes('velocity') ||
    ua.includes('valex') ||
    ua.includes('ronix') ||
    ua.includes('bunni') ||
    ua.includes('argon') ||
    ua.includes('celery') ||
    ua.includes('nezur') ||
    ua.includes('zorara') ||
    ua.includes('okhttp') ||
    ua.includes('keystone-lua')
  ) {
    return false;
  }

  // Standard browsers without Sec-Fetch headers still send Accept: text/html
  if (accept.includes('text/html') || accept.includes('application/xhtml+xml')) {
    return true;
  }

  return false;
}

export function negotiateEncoding(req: Request): 'br' | 'gzip' | null {
  const acceptEncoding = String(req.headers['accept-encoding'] || '').toLowerCase();
  if (!acceptEncoding) return null;
  if (/\bbr\b/.test(acceptEncoding)) return 'br';
  if (/\bgzip\b/.test(acceptEncoding)) return 'gzip';
  return null;
}

function matchesIfNoneMatch(ifNoneMatch: string | undefined, etagHeader: string): boolean {
  if (!ifNoneMatch) return false;
  const trimmed = ifNoneMatch.trim();
  if (trimmed === '*') return true;
  const normalize = (tag: string) => tag.trim().replace(/^W\//i, '');
  const expected = normalize(etagHeader);
  return trimmed.split(',').some((candidate) => normalize(candidate) === expected);
}

export interface LuaDeliveryPayload {
  code: string;
  etag?: string;
  getBrotli?: () => Buffer;
  getGzip?: () => Buffer;
}

export function sendLuaDeliveryResponse(
  req: Request,
  res: Response,
  payload: LuaDeliveryPayload
): void {
  const etagHeader = payload.etag ? `"${payload.etag}"` : undefined;

  res
    .setHeader('Cache-Control', 'private, no-cache, must-revalidate')
    .setHeader('Vary', 'Accept-Encoding')
    .setHeader('X-Content-Type-Options', 'nosniff')
    .setHeader('Content-Type', 'text/plain; charset=utf-8');

  if (etagHeader) {
    res.setHeader('ETag', etagHeader);
    const ifNoneMatch = req.headers['if-none-match'];
    const matchVal = Array.isArray(ifNoneMatch) ? ifNoneMatch[0] : ifNoneMatch;
    if (matchesIfNoneMatch(matchVal, etagHeader)) {
      res.status(304).end();
      return;
    }
  }

  const rawBytes = Buffer.byteLength(payload.code, 'utf8');
  const encoding = rawBytes > MIN_COMPRESS_BYTES ? negotiateEncoding(req) : null;

  if (encoding === 'br') {
    const compressed = payload.getBrotli
      ? payload.getBrotli()
      : zlib.brotliCompressSync(payload.code, {
          params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 5 },
        });
    res.status(200).setHeader('Content-Encoding', 'br').send(compressed);
    return;
  }

  if (encoding === 'gzip') {
    const compressed = payload.getGzip
      ? payload.getGzip()
      : zlib.gzipSync(payload.code, { level: 6 });
    res.status(200).setHeader('Content-Encoding', 'gzip').send(compressed);
    return;
  }

  res.status(200).send(payload.code);
}

function isCompressibleContentType(contentType: unknown): boolean {
  if (!contentType) return true;
  const ct = String(contentType).toLowerCase();
  return (
    ct.includes('application/json') ||
    ct.includes('text/') ||
    ct.includes('application/javascript') ||
    ct.includes('image/svg+xml')
  );
}

export function apiCompressionMiddleware(req: Request, res: Response, next: NextFunction): void {
  if (
    req.method === 'HEAD' ||
    req.path.startsWith('/loader/') ||
    req.path.startsWith('/api/obfuscate/download/')
  ) {
    next();
    return;
  }

  const encoding = negotiateEncoding(req);
  if (!encoding) {
    next();
    return;
  }

  const origSend = res.send.bind(res);
  let wrappedActive = false;

  res.send = function compressedSend(body?: unknown): Response {
    if (
      wrappedActive ||
      res.headersSent ||
      res.getHeader('Content-Encoding') ||
      res.statusCode === 204 ||
      res.statusCode === 304
    ) {
      return origSend(body);
    }

    if (typeof body !== 'string' && !Buffer.isBuffer(body)) {
      return origSend(body);
    }

    const buf = Buffer.isBuffer(body) ? body : Buffer.from(body, 'utf8');
    if (buf.byteLength < MIN_COMPRESS_BYTES) {
      return origSend(body);
    }

    const ct = res.getHeader('Content-Type');
    if (!isCompressibleContentType(ct)) {
      return origSend(body);
    }

    wrappedActive = true;
    res.setHeader('Vary', 'Accept-Encoding');

    if (buf.byteLength <= ASYNC_COMPRESS_THRESHOLD) {
      try {
        const out =
          encoding === 'br'
            ? zlib.brotliCompressSync(buf, {
                params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 4 },
              })
            : zlib.gzipSync(buf, { level: 4 });
        res.setHeader('Content-Encoding', encoding);
        res.removeHeader('Content-Length');
        return origSend(out);
      } catch {
        return origSend(body);
      }
    }

    const finishAsync = (err: Error | null, out: Buffer) => {
      if (err || res.headersSent) {
        if (!res.headersSent) {
          origSend(body);
        }
        return;
      }
      res.setHeader('Content-Encoding', encoding);
      res.removeHeader('Content-Length');
      origSend(out);
    };

    if (encoding === 'br') {
      zlib.brotliCompress(
        buf,
        { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 4 } },
        finishAsync
      );
    } else {
      zlib.gzip(buf, { level: 4 }, finishAsync);
    }
    return res;
  } as Response['send'];

  next();
}
