export type OxyPresetName = 'minimum' | 'balanced' | 'maximum' | 'swear';

export interface OxyfuscatorOptions {
  preset: OxyPresetName;
  seed: number;
  enableAntiTamper?: boolean;
  enableAntiHook?: boolean;
  enableAntiDump?: boolean;
  enableAntiEnvlog?: boolean;
  antiEnvlogMode?: 'fast' | 'full';
}

export interface RandomSource {
  next(): number;
  int(min: number, max: number): number;
  pick<T>(values: readonly T[]): T;
}

export interface TransformContext {
  options: OxyfuscatorOptions;
  random: RandomSource;
}

export interface TransformPass {
  readonly name: string;
  run(source: string, context: TransformContext): string;
}
