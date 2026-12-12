import { createPreset } from './presets.ts';
import { XorShift32 } from './random.ts';
import type { OxyPresetName, OxyfuscatorOptions, TransformContext } from './types.ts';

export function normalizeOxyPreset(raw: unknown): OxyPresetName {
  if (raw === 'minimum' || raw === 'balanced' || raw === 'maximum' || raw === 'swear') {
    return raw;
  }
  return 'maximum';
}

export function obfuscateOxy(source: string, options: OxyfuscatorOptions): {
  code: string;
  preset: OxyPresetName;
  seed: number;
  elapsedMs: number;
} {
  const start = performance.now();
  const seed = (options.seed >>> 0) || 0x4f787939;
  const preset = normalizeOxyPreset(options.preset);
  const context: TransformContext = {
    options: {
      preset,
      seed,
      enableAntiTamper: options.enableAntiTamper ?? true,
      enableAntiHook: options.enableAntiHook ?? true,
      enableAntiDump: options.enableAntiDump ?? true,
      enableAntiEnvlog: options.enableAntiEnvlog ?? true,
      antiEnvlogMode: options.antiEnvlogMode ?? 'full',
    },
    random: new XorShift32(seed),
  };

  let output = source;
  for (const pass of createPreset(preset, context)) {
    output = pass.run(output, context);
  }

  return {
    code: output,
    preset,
    seed,
    elapsedMs: Math.round((performance.now() - start) * 100) / 100,
  };
}

export * from './types.ts';
