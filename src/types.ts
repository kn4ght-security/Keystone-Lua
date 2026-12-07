export interface ScriptItem {
  id: string;
  name: string;
  description: string;
  requireAuth: boolean;
  sizeBytes: number;
  sourceType: 'pasted' | 'uploaded';
  originalFilename: string | null;
  sha256: string;
  createdAt: string;
  updatedAt: string;
  execCount: number;
  blockedCount: number;
  endpointUrl: string;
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
  layer: 'layer1_403' | 'layer2_bootstrap' | 'layer3_wrapper' | 'auth_denied';
  clientType: string;
  outcome: string;
  timestamp: string;
}

export interface LayerSimulationResult {
  layer: 'layer1' | 'layer2' | 'layer3';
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

export type ObfuscatorEngine = 'azt' | 'azt_wrapper' | 'streaming';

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
  | 'profile';
