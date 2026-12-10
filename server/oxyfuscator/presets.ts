import { EncodeNumbersPass } from './passes/encodeNumbers.ts';
import { EncodeStringsPass } from './passes/encodeStrings.ts';
import { FunctionBankPass } from './passes/functionBank.ts';
import { RenameLocalsPass } from './passes/renameLocals.ts';
import { StripCommentsPass } from './passes/stripComments.ts';
import type { OxyPresetName, TransformContext, TransformPass } from './types.ts';

export function createPreset(name: OxyPresetName, context: TransformContext): TransformPass[] {
  const passes: TransformPass[] = [];
  if (name === 'minimum') {
    passes.push(new RenameLocalsPass());
    return passes;
  }

  passes.push(new RenameLocalsPass(), new StripCommentsPass(), new EncodeStringsPass());

  if (name === 'maximum' || name === 'swear') {
    const antiTamper = context.options.enableAntiTamper !== false;
    passes.push(
      new EncodeNumbersPass(),
      new FunctionBankPass(antiTamper, 2),
      new FunctionBankPass(false, 3)
    );
  }
  return passes;
}
