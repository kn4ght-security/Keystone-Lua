import { analyzeLuauSyntax } from '../luauSyntax.ts';
import { tokenize } from '../tokenizer.ts';
import type { TransformContext, TransformPass } from '../types.ts';

function decodeSimpleQuoted(text: string): string | null {
  if (text.length < 2) return null;
  const quote = text[0];
  if ((quote !== '"' && quote !== "'") || text[text.length - 1] !== quote) return null;
  const body = text.slice(1, -1);
  if (body.includes('\\')) return null;
  return body;
}

function utf8Bytes(value: string): number[] {
  return Array.from(new TextEncoder().encode(value));
}

export class EncodeStringsPass implements TransformPass {
  readonly name = 'encode-strings';

  run(source: string, context: TransformContext): string {
    const tokens = tokenize(source);
    const { typeTokenIndices } = analyzeLuauSyntax(tokens);
    const nonce = `${context.options.seed.toString(36)}_${context.random
      .int(0x1000, 0xffff)
      .toString(36)}`;
    const decoder = `__oxy_s_${nonce}`;
    let changed = false;

    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i]!;
      if (token.kind !== 'string') continue;
      if (typeTokenIndices.has(i)) continue;

      const value = decodeSimpleQuoted(token.text);
      if (value === null || value.length === 0) continue;

      const bytes = utf8Bytes(value);
      if (bytes.length > 1024) continue;

      let prevSig: { kind: string; text: string } | undefined;
      for (let p = i - 1; p >= 0; p--) {
        const pt = tokens[p]!;
        if (pt.kind !== 'whitespace' && pt.kind !== 'comment') {
          prevSig = pt;
          break;
        }
      }
      const isParentlessCall =
        prevSig !== undefined &&
        (prevSig.kind === 'identifier' ||
          prevSig.kind === 'string' ||
          (prevSig.kind === 'interp_string' && prevSig.text.endsWith('`')) ||
          prevSig.text === ')' ||
          prevSig.text === ']' ||
          prevSig.text === '}');

      const key = context.random.int(7, 223);
      const encoded = bytes.map((byte) => (byte + key) % 256);
      const callExpr = `${decoder}({${encoded.join(',')}},${key})`;
      token.text = isParentlessCall ? `(${callExpr})` : callExpr;
      changed = true;
    }

    if (!changed) return source;

    const t = `__oxy_t_${nonce}`;
    const k = `__oxy_k_${nonce}`;
    const out = `__oxy_o_${nonce}`;
    const idx = `__oxy_i_${nonce}`;
    const helper = `local ${decoder}=function(${t},${k})local ${out}={} for ${idx}=1,#${t} do ${out}[${idx}]=string.char((${t}[${idx}]-${k})%256) end return table.concat(${out}) end\n`;
    return helper + tokens.map((token) => token.text).join('');
  }
}
