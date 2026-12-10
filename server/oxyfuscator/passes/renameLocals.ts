import { analyzeLuauSyntax } from '../luauSyntax.ts';
import { NameFactory } from '../names.ts';
import { tokenize, type Token } from '../tokenizer.ts';
import type { TransformContext, TransformPass } from '../types.ts';

interface Binding {
  original: string;
  replacement: string;
  activationIndex: number;
}

interface Scope {
  parent: Scope | null;
  bindings: Map<string, Binding[]>;
}

type BlockKind = 'if_stmt' | 'if_expr' | 'block' | 'repeat';

const IF_EXPR_PREV_TOKENS = new Set([
  '=',
  'return',
  '(',
  '[',
  '{',
  ',',
  '..',
  '+',
  '-',
  '*',
  '/',
  '//',
  '%',
  '^',
  '==',
  '~=',
  '<',
  '<=',
  '>',
  '>=',
  'and',
  'or',
  'not',
  '#',
  '+=',
  '-=',
  '*=',
  '/=',
  '//=',
  '%=',
  '^=',
  '..=',
]);

const UNTIL_CONTINUATION_PREV = new Set([
  'until',
  '(',
  '[',
  '{',
  ',',
  '.',
  ':',
  'not',
  '#',
  '+',
  '-',
  '*',
  '/',
  '//',
  '%',
  '^',
  '..',
  '==',
  '~=',
  '<',
  '<=',
  '>',
  '>=',
  'and',
  'or',
]);

const UNTIL_STOP_KEYWORDS = new Set([
  'end',
  'else',
  'elseif',
  'until',
  'return',
  'break',
  'local',
  'function',
  'if',
  'for',
  'while',
  'repeat',
  'do',
]);

function previousSignificant(tokens: Token[], sig: number[], sPos: number): Token | undefined {
  const prevIdx = sig[sPos - 1];
  return prevIdx === undefined ? undefined : tokens[prevIdx];
}

function isPropertyOrLabelIdentifier(
  tokens: Token[],
  index: number,
  tableKeyTokenIndices: Set<number>
): boolean {
  if (tableKeyTokenIndices.has(index)) return true;
  for (let i = index - 1; i >= 0; i--) {
    const token = tokens[i]!;
    if (token.kind !== 'whitespace' && token.kind !== 'comment') {
      return token.text === '.' || token.text === ':' || token.text === '::';
    }
  }
  return false;
}

function resolve(scope: Scope, name: string, tokenIndex: number): Binding | undefined {
  let current: Scope | null = scope;
  while (current) {
    const list = current.bindings.get(name);
    if (list) {
      for (let i = list.length - 1; i >= 0; i--) {
        const binding = list[i]!;
        if (tokenIndex >= binding.activationIndex) {
          return binding;
        }
      }
    }
    current = current.parent;
  }
  return undefined;
}

function isExprCompleteToken(tok: Token | undefined): boolean {
  if (!tok) return false;
  return (
    tok.kind === 'identifier' ||
    tok.kind === 'number' ||
    tok.kind === 'string' ||
    (tok.kind === 'interp_string' && tok.text.endsWith('`')) ||
    tok.text === ')' ||
    tok.text === ']' ||
    tok.text === '}' ||
    tok.text === 'true' ||
    tok.text === 'false' ||
    tok.text === 'nil' ||
    tok.text === 'end'
  );
}

function findLocalActivationIndex(
  tokens: Token[],
  sig: number[],
  startS: number,
  typeTokenIndices: Set<number>
): number {
  let s = startS;
  let bracketDepth = 0;
  let seenEq = false;
  let expectDeclIdent = true;
  let lastNonTypeTok: Token | undefined;
  let justClosedIfExprAt = -2;
  const miniBlocks: Array<'block' | 'if_expr' | 'if_stmt'> = [];

  while (s < sig.length) {
    const idx = sig[s]!;
    if (typeTokenIndices.has(idx)) {
      s++;
      continue;
    }
    const t = tokens[idx]!;
    const isTopLevel = bracketDepth === 0 && miniBlocks.length === 0;

    if (isTopLevel) {
      if (!seenEq) {
        if (expectDeclIdent && t.kind === 'identifier') {
          expectDeclIdent = false;
          lastNonTypeTok = t;
          s++;
          continue;
        }
        if (!expectDeclIdent && t.text === ',') {
          expectDeclIdent = true;
          lastNonTypeTok = t;
          s++;
          continue;
        }
        if (!expectDeclIdent && t.text === '=') {
          seenEq = true;
          lastNonTypeTok = t;
          s++;
          continue;
        }
        return idx;
      }
      if (t.text === ';') return idx;

      if (t.text === 'if') {
        const isExpr =
          justClosedIfExprAt === s - 1 ||
          (lastNonTypeTok !== undefined &&
            (lastNonTypeTok.text === '=' || IF_EXPR_PREV_TOKENS.has(lastNonTypeTok.text)));
        if (!isExpr) {
          return idx;
        }
        miniBlocks.push('if_expr');
        lastNonTypeTok = t;
        s++;
        continue;
      }

      if (
        t.kind === 'keyword' &&
        t.text !== 'function' &&
        t.text !== 'true' &&
        t.text !== 'false' &&
        t.text !== 'nil' &&
        t.text !== 'not' &&
        t.text !== 'and' &&
        t.text !== 'or'
      ) {
        return idx;
      }

      if (isExprCompleteToken(lastNonTypeTok) && (t.kind === 'identifier' || t.text === 'function')) {
        return idx;
      }
    }

    if (t.text === '(' || t.text === '[' || t.text === '{') {
      bracketDepth++;
    } else if (t.text === ')' || t.text === ']' || t.text === '}') {
      bracketDepth = Math.max(0, bracketDepth - 1);
    } else if (t.kind === 'keyword') {
      if (t.text === 'function' || t.text === 'do') {
        miniBlocks.push('block');
      } else if (t.text === 'if') {
        const topMini = miniBlocks[miniBlocks.length - 1];
        const isExpr =
          justClosedIfExprAt === s - 1 ||
          (lastNonTypeTok !== undefined &&
            (IF_EXPR_PREV_TOKENS.has(lastNonTypeTok.text) ||
              (topMini === 'if_expr' && (lastNonTypeTok.text === 'then' || lastNonTypeTok.text === 'else'))));
        miniBlocks.push(isExpr ? 'if_expr' : 'if_stmt');
      } else if (t.text === 'else') {
        if (miniBlocks[miniBlocks.length - 1] === 'if_expr') {
          miniBlocks.pop();
          justClosedIfExprAt = s;
        }
      } else if (t.text === 'end') {
        const topMini = miniBlocks[miniBlocks.length - 1];
        if (topMini === 'block' || topMini === 'if_stmt') {
          miniBlocks.pop();
        }
        if (bracketDepth === 0 && miniBlocks.length === 0 && seenEq) {
          const nextIdx = sig[s + 1];
          const nextTok = nextIdx !== undefined ? tokens[nextIdx] : undefined;
          if (
            nextTok &&
            nextTok.text !== ',' &&
            nextTok.text !== '(' &&
            nextTok.text !== '.' &&
            nextTok.text !== ':'
          ) {
            return nextIdx ?? idx + 1;
          }
        }
      }
    }

    lastNonTypeTok = t;
    s++;
  }

  return tokens.length;
}

export class RenameLocalsPass implements TransformPass {
  readonly name = 'rename-locals';

  run(source: string, context: TransformContext): string {
    const tokens = tokenize(source);
    const { sig, typeTokenIndices, tableKeyTokenIndices } = analyzeLuauSyntax(tokens);
    const names = new NameFactory(context);
    const root: Scope = { parent: null, bindings: new Map() };
    let scope = root;

    const tokenScopes = new Map<number, Scope>();
    const declarationTokens = new Set<number>();
    const blockStack: BlockKind[] = [];
    let pendingForVariables: number[] = [];
    let inUntilCond = false;
    let untilBracketDepth = 0;
    let justClosedIfExprAt = -2;

    const pushScope = () => {
      scope = { parent: scope, bindings: new Map() };
    };

    const popScope = () => {
      if (scope.parent) scope = scope.parent;
    };

    const declare = (tokenIndex: number, activationIndex: number) => {
      const token = tokens[tokenIndex]!;
      if (token.kind !== 'identifier') return;
      const binding: Binding = {
        original: token.text,
        replacement: names.next(),
        activationIndex,
      };
      const existing = scope.bindings.get(token.text);
      if (existing) {
        existing.push(binding);
      } else {
        scope.bindings.set(token.text, [binding]);
      }
      declarationTokens.add(tokenIndex);
      token.text = binding.replacement;
    };

    for (let s = 0; s < sig.length; s++) {
      const tokenIndex = sig[s]!;
      const token = tokens[tokenIndex]!;

      // Close `repeat ... until <cond>` scope once the `until` condition expression completes
      if (inUntilCond) {
        if (untilBracketDepth === 0) {
          const prev = previousSignificant(tokens, sig, s);
          const isStopWord =
            UNTIL_STOP_KEYWORDS.has(token.text) &&
            prev?.text !== '.' &&
            prev?.text !== ':';
          const isNewStatementIdent =
            token.kind === 'identifier' &&
            prev !== undefined &&
            !UNTIL_CONTINUATION_PREV.has(prev.text) &&
            !(prev.kind === 'interp_string' && prev.text.endsWith('{')) &&
            !typeTokenIndices.has(sig[s - 1]!);

          if (token.text === ';' || isStopWord || isNewStatementIdent) {
            inUntilCond = false;
            popScope();
            if (blockStack[blockStack.length - 1] === 'repeat') {
              blockStack.pop();
            }
          }
        }
        if (inUntilCond) {
          if (token.text === '(' || token.text === '[' || token.text === '{') {
            untilBracketDepth++;
          } else if (token.text === ')' || token.text === ']' || token.text === '}') {
            untilBracketDepth = Math.max(0, untilBracketDepth - 1);
          }
        }
      }

      tokenScopes.set(tokenIndex, scope);
      if (typeTokenIndices.has(tokenIndex)) continue;
      if (token.kind !== 'keyword') continue;

      if (token.text === 'local') {
        const nextIndex = sig[s + 1];
        if (nextIndex === undefined) continue;
        const next = tokens[nextIndex]!;
        if (next.text === 'function') {
          const nameIndex = sig[s + 2];
          if (nameIndex !== undefined && tokens[nameIndex]!.kind === 'identifier') {
            declare(nameIndex, nameIndex);
          }
          continue;
        }

        const activationIdx = findLocalActivationIndex(tokens, sig, s + 1, typeTokenIndices);
        let cursor = s + 1;
        while (cursor < sig.length) {
          const candidateIndex = sig[cursor]!;
          if (typeTokenIndices.has(candidateIndex)) {
            cursor++;
            continue;
          }
          const candidate = tokens[candidateIndex]!;
          if (candidate.kind === 'identifier') {
            declare(candidateIndex, activationIdx);
            cursor++;
            while (cursor < sig.length && typeTokenIndices.has(sig[cursor]!)) {
              cursor++;
            }
            const commaIndex = sig[cursor];
            if (commaIndex !== undefined && tokens[commaIndex]!.text === ',') {
              cursor++;
              continue;
            }
          }
          break;
        }
        continue;
      }

      if (token.text === 'function') {
        blockStack.push('block');
        pushScope();
        let cursor = s + 1;
        while (cursor < sig.length) {
          const cIdx = sig[cursor]!;
          if (tokens[cIdx]!.text === '(' && !typeTokenIndices.has(cIdx)) break;
          cursor++;
        }
        if (cursor < sig.length) {
          cursor++;
          while (cursor < sig.length) {
            const paramIndex = sig[cursor]!;
            const param = tokens[paramIndex]!;
            if (param.text === ')' && !typeTokenIndices.has(paramIndex)) break;
            if (!typeTokenIndices.has(paramIndex) && param.kind === 'identifier') {
              declare(paramIndex, paramIndex);
            }
            cursor++;
          }
        }
        continue;
      }

      if (token.text === 'for') {
        pendingForVariables = [];
        let cursor = s + 1;
        while (cursor < sig.length) {
          const candidateIndex = sig[cursor]!;
          if (typeTokenIndices.has(candidateIndex)) {
            cursor++;
            continue;
          }
          const candidate = tokens[candidateIndex]!;
          if (candidate.kind === 'identifier') {
            pendingForVariables.push(candidateIndex);
            cursor++;
            while (cursor < sig.length && typeTokenIndices.has(sig[cursor]!)) {
              cursor++;
            }
            const sepIndex = sig[cursor];
            if (sepIndex !== undefined && tokens[sepIndex]!.text === ',') {
              cursor++;
              continue;
            }
          }
          break;
        }
        continue;
      }

      if (token.text === 'if') {
        const prev = previousSignificant(tokens, sig, s);
        const insideIfExpr = blockStack[blockStack.length - 1] === 'if_expr';
        const isExpr =
          justClosedIfExprAt === s - 1 ||
          (prev !== undefined &&
            (IF_EXPR_PREV_TOKENS.has(prev.text) ||
              (insideIfExpr && (prev.text === 'then' || prev.text === 'else'))));
        blockStack.push(isExpr ? 'if_expr' : 'if_stmt');
        continue;
      }

      if (token.text === 'then') {
        if (blockStack[blockStack.length - 1] !== 'if_expr') {
          pushScope();
        }
        continue;
      }

      if (token.text === 'repeat') {
        blockStack.push('repeat');
        pushScope();
        continue;
      }

      if (token.text === 'do') {
        blockStack.push('block');
        pushScope();
        if (pendingForVariables.length) {
          for (const variableIndex of pendingForVariables) {
            declare(variableIndex, tokenIndex);
          }
          pendingForVariables = [];
        }
        continue;
      }

      if (token.text === 'else') {
        if (blockStack[blockStack.length - 1] === 'if_expr') {
          blockStack.pop();
          justClosedIfExprAt = s;
        } else {
          popScope();
          pushScope();
        }
        continue;
      }

      if (token.text === 'elseif') {
        if (blockStack[blockStack.length - 1] !== 'if_expr') {
          popScope();
        }
        continue;
      }

      if (token.text === 'end') {
        popScope();
        const top = blockStack[blockStack.length - 1];
        if (top === 'if_stmt' || top === 'block') {
          blockStack.pop();
        }
        continue;
      }

      if (token.text === 'until') {
        inUntilCond = true;
        untilBracketDepth = 0;
        continue;
      }
    }

    if (inUntilCond) {
      popScope();
    }

    for (const tokenIndex of sig) {
      if (typeTokenIndices.has(tokenIndex)) continue;
      const token = tokens[tokenIndex]!;
      const mappedScope = tokenScopes.get(tokenIndex) ?? root;
      if (
        token.kind === 'identifier' &&
        !declarationTokens.has(tokenIndex) &&
        !isPropertyOrLabelIdentifier(tokens, tokenIndex, tableKeyTokenIndices)
      ) {
        const binding = resolve(mappedScope, token.text, tokenIndex);
        if (binding && binding.replacement !== binding.original) {
          token.text = binding.replacement;
        }
      }
    }

    return tokens.map((token) => token.text).join('');
  }
}
