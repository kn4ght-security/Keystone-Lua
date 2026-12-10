import type { Token } from './tokenizer.ts';

export interface LuauSyntaxInfo {
  sig: number[];
  typeTokenIndices: Set<number>;
  tableKeyTokenIndices: Set<number>;
}

const STATEMENT_START_WORDS = new Set([
  'local',
  'function',
  'return',
  'if',
  'for',
  'while',
  'repeat',
  'do',
  'end',
  'else',
  'elseif',
  'until',
  'break',
]);

const EXPR_BINARY_STOP_OPS = new Set([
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
  '<=',
  '>=',
  '+=',
  '-=',
  '*=',
  '/=',
  '//=',
  '%=',
  '^=',
  '..=',
  'and',
  'or',
  '=',
  ';',
  ',',
  ')',
  ']',
  '}',
  'then',
  'do',
  'in',
]);

export function significantIndices(tokens: Token[]): number[] {
  const result: number[] = [];
  for (let i = 0; i < tokens.length; i++) {
    const kind = tokens[i]!.kind;
    if (kind !== 'whitespace' && kind !== 'comment') {
      result.push(i);
    }
  }
  return result;
}

export function analyzeLuauSyntax(tokens: Token[]): LuauSyntaxInfo {
  const sig = significantIndices(tokens);
  const typeTokenIndices = new Set<number>();
  const tableKeyTokenIndices = new Set<number>();

  const tokAt = (sPos: number): Token | undefined => {
    const idx = sig[sPos];
    return idx === undefined ? undefined : tokens[idx];
  };

  function consumeGenericAngles(startS: number): number {
    const first = tokAt(startS);
    if (!first || first.text !== '<') return startS - 1;
    let depth = 0;
    let s = startS;
    while (s < sig.length) {
      const idx = sig[s]!;
      const t = tokens[idx]!;
      typeTokenIndices.add(idx);
      if (t.text === '<') depth++;
      else if (t.text === '>') {
        depth--;
        if (depth === 0) return s;
      }
      s++;
    }
    return sig.length - 1;
  }

  function consumeTypeExpr(
    startS: number,
    stopTokens: Set<string>,
    allowNewlineContinuation: boolean
  ): number {
    let paren = 0;
    let brace = 0;
    let bracket = 0;
    let angle = 0;
    let s = startS;
    let prevTok: Token | undefined;
    let expectingAtom = true;

    while (s < sig.length) {
      const idx = sig[s]!;
      const t = tokens[idx]!;
      const depth = paren + brace + bracket + angle;

      if (depth === 0) {
        if (stopTokens.has(t.text)) {
          break;
        }
        if (
          allowNewlineContinuation &&
          prevTok &&
          t.line > prevTok.line &&
          prevTok.text !== '=' &&
          prevTok.text !== '|' &&
          prevTok.text !== '&' &&
          prevTok.text !== '->' &&
          prevTok.text !== '.' &&
          t.text !== '|' &&
          t.text !== '&' &&
          t.text !== '->' &&
          t.text !== '.' &&
          t.text !== '?'
        ) {
          break;
        }
        if (t.text === '<' && (!prevTok || (prevTok.kind !== 'identifier' && prevTok.text !== '>'))) {
          break;
        }
        if (
          STATEMENT_START_WORDS.has(t.text) &&
          prevTok?.text !== '.' &&
          prevTok?.text !== ':'
        ) {
          break;
        }
        if (!expectingAtom) {
          const canContinue =
            t.text === '.' ||
            t.text === '|' ||
            t.text === '&' ||
            t.text === '->' ||
            t.text === '?' ||
            (t.text === '<' && prevTok !== undefined && (prevTok.kind === 'identifier' || prevTok.text === '>')) ||
            (t.text === '(' && prevTok?.text === 'typeof');
          if (!canContinue) {
            break;
          }
        }
      }

      typeTokenIndices.add(idx);

      if (t.text === '(') {
        paren++;
        expectingAtom = false;
      } else if (t.text === ')') {
        paren = Math.max(0, paren - 1);
        if (paren === 0 && brace === 0 && bracket === 0 && angle === 0) {
          expectingAtom = false;
        }
      } else if (t.text === '{') {
        brace++;
        expectingAtom = false;
      } else if (t.text === '}') {
        brace = Math.max(0, brace - 1);
        if (paren === 0 && brace === 0 && bracket === 0 && angle === 0) {
          expectingAtom = false;
        }
      } else if (t.text === '[') {
        bracket++;
        expectingAtom = false;
      } else if (t.text === ']') {
        bracket = Math.max(0, bracket - 1);
        if (paren === 0 && brace === 0 && bracket === 0 && angle === 0) {
          expectingAtom = false;
        }
      } else if (t.text === '<') {
        angle++;
        expectingAtom = false;
      } else if (t.text === '>') {
        if (angle > 0) angle--;
        if (paren === 0 && brace === 0 && bracket === 0 && angle === 0) {
          expectingAtom = false;
        }
      } else if (depth === 0) {
        if (t.text === '.' || t.text === '|' || t.text === '&' || t.text === '->') {
          expectingAtom = true;
        } else {
          expectingAtom = false;
        }
      }

      prevTok = t;
      s++;
    }

    return s - 1;
  }

  const containerStack: Array<'table' | 'block'> = [];

  for (let s = 0; s < sig.length; s++) {
    const idx = sig[s]!;
    if (typeTokenIndices.has(idx)) continue;
    const t = tokens[idx]!;

    // Track table constructors vs code blocks so statements inside `{ f = function() ... end }` are not treated as table keys
    if (t.text === '{') {
      containerStack.push('table');
      continue;
    }
    if (t.text === '}') {
      if (containerStack[containerStack.length - 1] === 'table') {
        containerStack.pop();
      }
      continue;
    }
    if (t.kind === 'keyword' && (t.text === 'do' || t.text === 'then')) {
      const prev = tokAt(s - 1);
      // Only push block for `if` statement `then` or `for`/`while`/`do` blocks; `if` expr does not have `end`
      if (t.text === 'do') {
        containerStack.push('block');
      } else {
        // Check backward whether this `then` is for a statement `if` vs an expression `if`
        let inExpr = false;
        for (let k = s - 1; k >= 0; k--) {
          const kt = tokAt(k)!;
          if (kt.text === 'if') {
            const beforeIf = tokAt(k - 1);
            if (
              beforeIf &&
              (beforeIf.text === '=' ||
                beforeIf.text === 'return' ||
                beforeIf.text === '(' ||
                beforeIf.text === '[' ||
                beforeIf.text === '{' ||
                beforeIf.text === ',' ||
                beforeIf.text === 'and' ||
                beforeIf.text === 'or' ||
                beforeIf.text === 'not')
            ) {
              inExpr = true;
            }
            break;
          }
        }
        if (!inExpr) {
          containerStack.push('block');
        }
      }
      void prev;
      continue;
    }
    if (t.kind === 'keyword' && t.text === 'end') {
      if (containerStack[containerStack.length - 1] === 'block') {
        containerStack.pop();
      }
      continue;
    }

    if (containerStack[containerStack.length - 1] === 'table' && t.kind === 'identifier') {
      const prev = tokAt(s - 1);
      const next = tokAt(s + 1);
      if (
        prev &&
        (prev.text === '{' || prev.text === ',' || prev.text === ';') &&
        next?.text === '='
      ) {
        tableKeyTokenIndices.add(idx);
      }
    }

    // Luau type / export type declaration
    if (
      (t.text === 'export' && tokAt(s + 1)?.text === 'type' && tokAt(s + 2)?.kind === 'identifier') ||
      (t.text === 'type' && tokAt(s + 1)?.kind === 'identifier')
    ) {
      let cursor = t.text === 'export' ? s + 1 : s;
      const nameIdx = sig[cursor + 1]!;
      const afterName = tokAt(cursor + 2);
      if (afterName && (afterName.text === '=' || afterName.text === '<')) {
        typeTokenIndices.add(idx);
        typeTokenIndices.add(sig[cursor]!);
        typeTokenIndices.add(nameIdx);
        cursor = cursor + 2;
        if (tokAt(cursor)?.text === '<') {
          cursor = consumeGenericAngles(cursor) + 1;
        }
        if (tokAt(cursor)?.text === '=') {
          typeTokenIndices.add(sig[cursor]!);
          const endS = consumeTypeExpr(cursor + 1, new Set([';']), true);
          s = Math.max(s, endS);
          continue;
        }
      }
    }

    // Luau type cast `:: Type`
    if (t.text === '::') {
      typeTokenIndices.add(idx);
      const endS = consumeTypeExpr(s + 1, EXPR_BINARY_STOP_OPS, false);
      s = Math.max(s, endS);
      continue;
    }

    // Luau typed `local a: T, b: U = ...`
    if (t.text === 'local' && tokAt(s + 1)?.text !== 'function') {
      let cursor = s + 1;
      while (cursor < sig.length) {
        const cand = tokAt(cursor);
        if (!cand || cand.kind !== 'identifier') break;
        cursor++;
        if (tokAt(cursor)?.text === ':') {
          typeTokenIndices.add(sig[cursor]!);
          cursor = consumeTypeExpr(cursor + 1, new Set([',', '=', ';']), false) + 1;
        }
        if (tokAt(cursor)?.text === ',') {
          cursor++;
          continue;
        }
        break;
      }
      continue;
    }

    // Luau typed `for k: K, v: V in ...` or `for i: number = ...`
    if (t.text === 'for') {
      let cursor = s + 1;
      while (cursor < sig.length) {
        const cand = tokAt(cursor);
        if (!cand || cand.kind !== 'identifier') break;
        cursor++;
        if (tokAt(cursor)?.text === ':') {
          typeTokenIndices.add(sig[cursor]!);
          cursor = consumeTypeExpr(cursor + 1, new Set([',', '=', 'in']), false) + 1;
        }
        if (tokAt(cursor)?.text === ',') {
          cursor++;
          continue;
        }
        break;
      }
      continue;
    }

    // Function generics `<T>`, parameter types `(a: T, b: U)`, and return type `: R`
    if (t.text === 'function') {
      containerStack.push('block');
      let cursor = s + 1;
      while (cursor < sig.length) {
        const curTok = tokAt(cursor);
        if (!curTok) break;
        if (curTok.text === '<') {
          cursor = consumeGenericAngles(cursor) + 1;
          break;
        }
        if (curTok.text === '(') break;
        cursor++;
      }
      if (tokAt(cursor)?.text === '<') {
        cursor = consumeGenericAngles(cursor) + 1;
      }
      if (tokAt(cursor)?.text === '(') {
        cursor++;
        while (cursor < sig.length) {
          const curTok = tokAt(cursor);
          if (!curTok) break;
          if (curTok.text === ')') {
            cursor++;
            break;
          }
          if (curTok.text === ':') {
            typeTokenIndices.add(sig[cursor]!);
            cursor = consumeTypeExpr(cursor + 1, new Set([',', ')']), false) + 1;
            continue;
          }
          cursor++;
        }
        // Optional return type annotation: `): ReturnType`
        if (tokAt(cursor)?.text === ':') {
          typeTokenIndices.add(sig[cursor]!);
          consumeTypeExpr(
            cursor + 1,
            new Set([
              'local',
              'function',
              'return',
              'if',
              'for',
              'while',
              'repeat',
              'do',
              'end',
              'else',
              'elseif',
              'until',
              'break',
              ';',
              ')',
              ',',
              '}',
              ']',
            ]),
            true
          );
        }
      }
      continue;
    }
  }

  return { sig, typeTokenIndices, tableKeyTokenIndices };
}
