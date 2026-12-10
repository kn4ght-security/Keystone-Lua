import { analyzeLuauSyntax } from '../luauSyntax.ts';
import { tokenize } from '../tokenizer.ts';
import type { TransformContext, TransformPass } from '../types.ts';

function parseIntegerLiteral(text: string): number | null {
  const clean = text.replace(/_/g, '');
  if (/^\d+$/.test(clean)) {
    const val = Number(clean);
    return Number.isSafeInteger(val) ? val : null;
  }
  if (/^0[bB][01]+$/.test(clean)) {
    const val = Number.parseInt(clean.slice(2), 2);
    return Number.isSafeInteger(val) ? val : null;
  }
  return null;
}

export class EncodeNumbersPass implements TransformPass {
  readonly name = 'encode-numbers';

  run(source: string, context: TransformContext): string {
    const tokens = tokenize(source);
    const { typeTokenIndices } = analyzeLuauSyntax(tokens);

    for (let idx = 0; idx < tokens.length; idx++) {
      const token = tokens[idx]!;
      if (token.kind !== 'number') continue;
      if (typeTokenIndices.has(idx)) continue;

      const value = parseIntegerLiteral(token.text);
      if (value === null) continue;
      if (Math.abs(value) > 0x3fffffff) continue;

      const delta = context.random.int(17, 8191);
      const mode = context.random.int(0, 2);
      if (mode === 0) {
        token.text = `(${value + delta}-${delta})`;
      } else if (mode === 1) {
        token.text = `(${value - delta}+${delta})`;
      } else {
        const left = context.random.int(2, 31);
        token.text = `((${value + left})-${left})`;
      }
    }

    return tokens.map((token) => token.text).join('');
  }
}
