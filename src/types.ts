export type HostedObfuscatorEngine =
  | 'azt'
  | 'catph'
  | 'mercury'
  | 'oxyfuscator'
  | 'cirus'
  | 'boronide'
  | 'ironbrew';

export interface ScriptItem {
  id: string;
  name: string;
  description: string;
  requireAuth: boolean;
  obfuscatorEngine?: HostedObfuscatorEngine;
  enableAntiEnvlog?: boolean;
  sizeBytes: number;
  sourceType: 'pasted' | 'uploaded';
  originalFilename: string | null;
  sha256: string;
  createdAt: string;
  updatedAt: string;
  execCount: number;
  blockedCount: number;
  endpointUrl: string;
  wrapperUrl?: string;
  protectedUrl: string;
  loadstring: string;
}

export interface AuthKeyItem {
  id: string;
  key: string;
  label: string;
  scriptId: string | 'ALL';
  hwid: string | null;
  active: boolean;
  expiresAt: string | null;
  createdAt: string;
  lastUsedAt: string | null;
  uses: number;
}

export interface AccessLogItem {
  id: string;
  scriptId: string;
  layer:
    | 'layer1_403'
    | 'layer2_bootstrap'
    | 'layer3_wrapper'
    | 'protected_payload'
    | 'auth_denied';
  clientType: string;
  outcome: string;
  timestamp: string;
}

export interface LayerSimulationResult {
  layer: 'layer1' | 'bootstrap' | 'wrapper' | 'payload';
  httpStatus: number;
  contentType?: string;
  preview: string;
  loadstring?: string;
  error?: string;
}

export type AuthProviderType = 'google' | 'password';

export interface UserProfile {
  uid: string;
  displayName: string;
  email: string;
  emailVerified: boolean;
  provider: AuthProviderType;
  photoURL: string;
  hasProfilePassword: boolean;
  createdAt: string;
  updatedAt: string;
}

export type ObfuscatorEngine =
  | 'catph'
  | 'azt'
  | 'mercury'
  | 'oxyfuscator'
  | 'cirus'
  | 'boronide'
  | 'ironbrew'
  | 'streaming';
export type MercuryPreset = 'minimum' | 'standard' | 'maximum';
export type MercuryTarget = 'roblox' | 'luau';
export type OxyPreset = 'minimum' | 'balanced' | 'maximum' | 'swear';
export type CirusTier = 'cat' | 'fox' | 'tiger';
export type BoronidePreset = 'fast' | 'standard' | 'maximum';
export type IronBrewPreset = 'fast' | 'standard' | 'maximum';

export interface ObfuscateResult {
  engine: ObfuscatorEngine;
  engineLabel: string;
  code: string;
  truncatedPreview?: boolean;
  downloadToken?: string;
  elapsedMs: number;
  inputBytes: number;
  outputBytes: number;
  stats: {
    tokenCount: number;
    statementCount: number;
    constantPoolSize: number;
    irInstructionCount: number;
    payloadLength: number;
  };
}

export type ActiveView =
  | 'create'
  | 'obfuscator'
  | 'vault'
  | 'inspector'
  | 'keys'
  | 'logs'
  | 'profile'
  | 'legal';
