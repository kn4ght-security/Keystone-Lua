export type BoronidePreset = 'fast' | 'standard' | 'maximum';

export const MAX_BORONIDE_BYTES = 1024 * 1024; // 1 MB Boronide VM threshold; larger scripts route to Native Buffer Streaming

export function normalizeBoronidePreset(raw: unknown): BoronidePreset {
  if (raw === 'fast' || raw === 'standard' || raw === 'maximum') {
    return raw;
  }
  return 'maximum';
}
