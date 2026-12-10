import type { TransformContext } from './types.ts';

const SWEAR_NAMES = [
  'fuck',
  'shit',
  'damn',
  'bastard',
  'ass',
  'crap',
  'hell',
  'motherfucker',
  'bullshit',
  'dumbass',
  'shithead',
  'fuckface',
  'jackass',
  'dipshit',
  'asshat',
  'fuckwit',
  'shitbag',
  'wanker',
  'bollocks',
  'arse',
] as const;

const NORMAL_HEADS = ['l', 'I', 'O', 'v', 'x', 'q', 'z', '_'] as const;
const NORMAL_TAIL = 'IlO01vxqz_';

const LUA_KEYWORDS = new Set([
  'and',
  'break',
  'do',
  'else',
  'elseif',
  'end',
  'false',
  'for',
  'function',
  'if',
  'in',
  'local',
  'nil',
  'not',
  'or',
  'repeat',
  'return',
  'then',
  'true',
  'until',
  'while',
  'goto',
]);

export class NameFactory {
  private used = new Set<string>();
  private swearIndex = 0;
  private readonly context: TransformContext;

  constructor(context: TransformContext) {
    this.context = context;
  }

  next(): string {
    if (this.context.options.preset === 'swear') {
      while (true) {
        const base = SWEAR_NAMES[this.swearIndex % SWEAR_NAMES.length]!;
        const round = Math.floor(this.swearIndex / SWEAR_NAMES.length);
        this.swearIndex++;
        const candidate = round === 0 ? base : `${base}_${round.toString(36)}`;
        if (!this.used.has(candidate) && !LUA_KEYWORDS.has(candidate)) {
          this.used.add(candidate);
          return candidate;
        }
      }
    }

    while (true) {
      let name = this.context.random.pick(NORMAL_HEADS);
      const length = this.context.random.int(5, 11);
      for (let i = 1; i < length; i++) {
        name += NORMAL_TAIL[this.context.random.int(0, NORMAL_TAIL.length - 1)]!;
      }
      if (!this.used.has(name) && !LUA_KEYWORDS.has(name)) {
        this.used.add(name);
        return name;
      }
    }
  }
}
