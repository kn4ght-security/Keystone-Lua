import { buildRuntimeGuardLua } from '../../runtimeGuards.ts';
import type { TransformContext, TransformPass } from '../types.ts';

export class RuntimeProtectionPass implements TransformPass {
  readonly name = 'runtime-protection';

  run(source: string, context: TransformContext): string {
    const enableAntiTamper = context.options.enableAntiTamper !== false;
    const enableAntiHook = context.options.enableAntiHook !== false;
    const enableAntiDump = context.options.enableAntiDump !== false;
    const enableAntiEnvlog = context.options.enableAntiEnvlog !== false;
    const antiEnvlogMode = context.options.antiEnvlogMode === 'fast' ? 'fast' : 'full';

    if (!enableAntiTamper && !enableAntiHook && !enableAntiDump && !enableAntiEnvlog) {
      return source;
    }

    const guard = buildRuntimeGuardLua({
      enableAntiTamper,
      enableAntiHook,
      enableAntiDump,
      enableAntiEnvlog,
      antiEnvlogMode,
    });
    return `${guard}\n${source}`;
  }
}
