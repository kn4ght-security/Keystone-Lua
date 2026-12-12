import { EncodeNumbersPass } from './passes/encodeNumbers.ts';
import { EncodeStringsPass } from './passes/encodeStrings.ts';
import { FunctionBankPass } from './passes/functionBank.ts';
import { RenameLocalsPass } from './passes/renameLocals.ts';
import { RuntimeProtectionPass } from './passes/runtimeProtection.ts';
import { StripCommentsPass } from './passes/stripComments.ts';
import type { OxyPresetName, TransformContext, TransformPass } from './types.ts';

export function createPreset(name: OxyPresetName, context: TransformContext): TransformPass[] {
  const passes: TransformPass[] = [];
  if (name === 'minimum') {
    passes.push(new RenameLocalsPass(), new RuntimeProtectionPass());
    return passes;
  }

  passes.push(new RenameLocalsPass(), new StripCommentsPass(), new EncodeStringsPass());

  if (name === 'maximum' || name === 'swear') {
    const antiTamper = context.options.enableAntiTamper !== false;
    const antiHook = context.options.enableAntiHook !== false;
    const antiDump = context.options.enableAntiDump !== false;
    const antiEnvlog = context.options.enableAntiEnvlog !== false;
    const antiEnvlogMode = context.options.antiEnvlogMode === 'fast' ? 'fast' : 'full';
    passes.push(
      new EncodeNumbersPass(),
      new FunctionBankPass(antiTamper, 2, antiHook, antiDump, antiEnvlog, 'fast'),
      new FunctionBankPass(antiTamper, 3, antiHook, antiDump, antiEnvlog, antiEnvlogMode)
    );
    return passes;
  }

  passes.push(new RuntimeProtectionPass());
  return passes;
}
