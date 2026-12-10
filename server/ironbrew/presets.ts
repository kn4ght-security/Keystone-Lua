export type IronBrewPreset = 'fast' | 'standard' | 'maximum';

export const MAX_IRONBREW_BYTES = 1024 * 1024; // 1 MB IronBrew 2 VM threshold; larger scripts route to Native Buffer Streaming

export function normalizeIronBrewPreset(raw: unknown): IronBrewPreset {
  if (raw === 'fast' || raw === 'standard' || raw === 'maximum') {
    return raw;
  }
  return 'maximum';
}
