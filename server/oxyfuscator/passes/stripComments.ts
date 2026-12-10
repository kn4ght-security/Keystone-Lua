import { tokenize } from '../tokenizer.ts';
import type { TransformContext, TransformPass } from '../types.ts';

export class StripCommentsPass implements TransformPass {
  readonly name = 'strip-comments';

  run(source: string, _context: TransformContext): string {
    return tokenize(source)
      .map((token) => {
        if (token.kind !== 'comment') return token.text;
        if (token.text.startsWith('--!')) return token.text;
        const newlines = (token.text.match(/\n/g) ?? []).length;
        return newlines > 0 ? '\n'.repeat(newlines) : ' ';
      })
      .join('');
  }
}
