export type MercuryPreset = 'minimum' | 'standard' | 'maximum';
export type MercuryTarget = 'roblox' | 'luau';

export const MAX_MERCURY_BYTES = 450 * 1024; // 450 KB official Mercury API limit
const DEFAULT_MERCURY_ENDPOINT = 'https://getmercury.it/api/v1/obfuscate';
const MERCURY_TIMEOUT_MS = 60_000;

export class MercuryApiError extends Error {
  readonly statusCode: number;

  constructor(message: string, statusCode = 500) {
    super(message);
    this.name = 'MercuryApiError';
    this.statusCode = statusCode;
  }
}

export interface MercuryObfuscateResult {
  code: string;
  preset: MercuryPreset;
  target: MercuryTarget;
  outputBytes: number;
  durationMs: number;
  quota?: unknown;
}

export function normalizeMercuryPreset(raw: unknown): MercuryPreset {
  if (raw === 'minimum' || raw === 'standard' || raw === 'maximum') {
    return raw;
  }
  return 'maximum';
}

export function normalizeMercuryTarget(raw: unknown): MercuryTarget {
  if (raw === 'luau' || raw === 'roblox') {
    return raw;
  }
  return 'roblox';
}

export function getMercuryApiKey(): string {
  return (process.env.MERCURY_API_KEY || '').trim();
}

export function isMercuryConfigured(): boolean {
  return getMercuryApiKey().length > 0;
}

function resolveMercuryEndpoint(): string {
  const configured = (process.env.MERCURY_API_URL || '').trim();
  if (!configured) return DEFAULT_MERCURY_ENDPOINT;
  return configured;
}

// Mercury API enforces a strict limit of 1 concurrent request per API key.
// Serialize outgoing Mercury requests through an in-process async mutex queue.
let mercuryMutexChain: Promise<void> = Promise.resolve();

function runSerializedMercury<T>(task: () => Promise<T>): Promise<T> {
  const run = mercuryMutexChain.then(task, task);
  mercuryMutexChain = run.then(
    () => undefined,
    () => undefined
  );
  return run;
}

interface MercuryRawResponse {
  ok?: boolean;
  output?: string;
  preset?: string;
  target?: string;
  telemetry?: {
    outputBytes?: number;
    durationMs?: number;
  };
  quota?: unknown;
  error?: string;
  message?: string;
}

export async function runMercuryObfuscate(params: {
  source: string;
  preset?: MercuryPreset;
  target?: MercuryTarget;
}): Promise<MercuryObfuscateResult> {
  const apiKey = getMercuryApiKey();
  if (!apiKey) {
    throw new MercuryApiError(
      'Mercury API key is not configured on the server. Set MERCURY_API_KEY in Secrets to enable Mercury obfuscation.',
      503
    );
  }

  if (!params.source || !params.source.trim()) {
    throw new MercuryApiError('Script source cannot be empty.', 400);
  }

  const inputBytes = Buffer.byteLength(params.source, 'utf8');
  if (inputBytes > MAX_MERCURY_BYTES) {
    throw new MercuryApiError(
      'Script exceeds Mercury API maximum payload size of 450 KB.',
      413
    );
  }

  const preset = normalizeMercuryPreset(params.preset);
  const target = normalizeMercuryTarget(params.target);
  const endpoint = resolveMercuryEndpoint();

  return runSerializedMercury(async () => {
    const startMs = Date.now();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), MERCURY_TIMEOUT_MS);

    try {
      const response = await fetch(endpoint, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${apiKey}`,
          'Content-Type': 'application/json',
          Accept: 'application/json',
        },
        body: JSON.stringify({
          code: params.source,
          preset,
          target,
        }),
        signal: controller.signal,
      });

      const rawText = await response.text();
      let parsed: MercuryRawResponse | null = null;
      if (rawText.trim()) {
        try {
          parsed = JSON.parse(rawText) as MercuryRawResponse;
        } catch {
          parsed = null;
        }
      }

      if (!response.ok || !parsed?.ok || typeof parsed.output !== 'string') {
        const apiMessage = parsed?.error || parsed?.message;
        if (response.status === 401) {
          throw new MercuryApiError(
            apiMessage || 'Mercury API authentication failed (401): check MERCURY_API_KEY.',
            401
          );
        }
        if (response.status === 413) {
          throw new MercuryApiError(
            apiMessage || 'Mercury API rejected payload: script exceeds 450 KB limit.',
            413
          );
        }
        if (response.status === 429) {
          throw new MercuryApiError(
            apiMessage || 'Mercury API rate limit or daily quota reached (429). Please retry shortly.',
            429
          );
        }
        if (response.status === 400) {
          throw new MercuryApiError(
            apiMessage || 'Mercury API rejected the request parameters or Luau source syntax (400).',
            400
          );
        }
        throw new MercuryApiError(
          apiMessage || `Mercury API request failed with HTTP ${response.status}.`,
          response.status >= 400 && response.status < 600 ? response.status : 502
        );
      }

      const output = parsed.output;
      const outputBytes =
        typeof parsed.telemetry?.outputBytes === 'number' && parsed.telemetry.outputBytes > 0
          ? parsed.telemetry.outputBytes
          : Buffer.byteLength(output, 'utf8');
      const durationMs =
        typeof parsed.telemetry?.durationMs === 'number' && parsed.telemetry.durationMs >= 0
          ? parsed.telemetry.durationMs
          : Math.max(1, Date.now() - startMs);

      return {
        code: output,
        preset: normalizeMercuryPreset(parsed.preset ?? preset),
        target: normalizeMercuryTarget(parsed.target ?? target),
        outputBytes,
        durationMs,
        quota: parsed.quota,
      };
    } catch (err) {
      if (err instanceof MercuryApiError) {
        throw err;
      }
      if (err instanceof Error && err.name === 'AbortError') {
        throw new MercuryApiError('Mercury API request timed out after 60 seconds.', 504);
      }
      throw new MercuryApiError(
        err instanceof Error
          ? `Failed to reach Mercury API: ${err.message}`
          : 'Failed to reach Mercury API.',
        502
      );
    } finally {
      clearTimeout(timer);
    }
  });
}
