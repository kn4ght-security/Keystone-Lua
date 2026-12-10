export type TokenKind =
  | 'identifier'
  | 'keyword'
  | 'number'
  | 'string'
  | 'interp_string'
  | 'comment'
  | 'whitespace'
  | 'symbol';

export interface Token {
  kind: TokenKind;
  text: string;
  line: number;
}

const KEYWORDS = new Set([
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
]);

const MULTI_CHAR_OPS = [
  '...',
  '..=',
  '//=',
  '<<=',
  '>>=',
  '==',
  '~=',
  '<=',
  '>=',
  '::',
  '+=',
  '-=',
  '*=',
  '/=',
  '%=',
  '^=',
  '//',
  '<<',
  '>>',
  '..',
  '->',
];

function isIdentStart(ch: string): boolean {
  return /[A-Za-z_]/.test(ch);
}

function isIdent(ch: string): boolean {
  return /[A-Za-z0-9_]/.test(ch);
}

function readLongBracket(source: string, start: number): number | null {
  if (source[start] !== '[') return null;
  let i = start + 1;
  let equals = 0;
  while (source[i] === '=') {
    equals++;
    i++;
  }
  if (source[i] !== '[') return null;
  const close = ']' + '='.repeat(equals) + ']';
  const end = source.indexOf(close, i + 1);
  return end === -1 ? source.length : end + close.length;
}

function readNumberLiteral(source: string, start: number): number {
  const ch = source[start]!;
  // Leading dot float: .5 or .1_2e3
  if (ch === '.') {
    let j = start + 1;
    while (j < source.length && /[0-9_]/.test(source[j]!)) j++;
    if (j < source.length && (source[j] === 'e' || source[j] === 'E')) {
      j++;
      if (source[j] === '+' || source[j] === '-') j++;
      while (j < source.length && /[0-9_]/.test(source[j]!)) j++;
    }
    return j;
  }

  // Hexadecimal literal (integers & hex floats)
  if (ch === '0' && (source[start + 1] === 'x' || source[start + 1] === 'X')) {
    let j = start + 2;
    while (j < source.length && /[0-9A-Fa-f_]/.test(source[j]!)) j++;
    if (source[j] === '.' && source[j + 1] !== '.') {
      j++;
      while (j < source.length && /[0-9A-Fa-f_]/.test(source[j]!)) j++;
    }
    if (j < source.length && (source[j] === 'p' || source[j] === 'P')) {
      j++;
      if (source[j] === '+' || source[j] === '-') j++;
      while (j < source.length && /[0-9_]/.test(source[j]!)) j++;
    }
    return j;
  }

  // Luau binary literal: 0b1010_0101
  if (ch === '0' && (source[start + 1] === 'b' || source[start + 1] === 'B')) {
    let j = start + 2;
    while (j < source.length && /[01_]/.test(source[j]!)) j++;
    return j;
  }

  // Decimal literal (do NOT swallow '..' concatenation operator)
  let j = start + 1;
  while (j < source.length && /[0-9_]/.test(source[j]!)) j++;
  if (source[j] === '.' && source[j + 1] !== '.') {
    j++;
    while (j < source.length && /[0-9_]/.test(source[j]!)) j++;
  }
  if (j < source.length && (source[j] === 'e' || source[j] === 'E')) {
    j++;
    if (source[j] === '+' || source[j] === '-') j++;
    while (j < source.length && /[0-9_]/.test(source[j]!)) j++;
  }
  return j;
}

export function tokenize(source: string): Token[] {
  const tokens: Token[] = [];
  let line = 1;

  const push = (kind: TokenKind, text: string, tokenLine = line) => {
    if (!text) return;
    tokens.push({ kind, text, line: tokenLine });
    line += (text.match(/\n/g) ?? []).length;
  };

  function scanRange(start: number, endLimit: number, stopOnCloseBrace: boolean): number {
    let i = start;
    let braceDepth = 0;

    while (i < endLimit) {
      const startLine = line;
      const ch = source[i]!;

      if (stopOnCloseBrace) {
        if (ch === '{') {
          braceDepth++;
        } else if (ch === '}') {
          if (braceDepth === 0) {
            return i;
          }
          braceDepth--;
        }
      }

      if (/\s/.test(ch)) {
        let j = i + 1;
        while (j < endLimit && /\s/.test(source[j]!)) j++;
        push('whitespace', source.slice(i, j), startLine);
        i = j;
        continue;
      }

      if (source.startsWith('--', i)) {
        const longStart = readLongBracket(source, i + 2);
        if (longStart !== null) {
          push('comment', source.slice(i, longStart), startLine);
          i = longStart;
          continue;
        }
        let j = i + 2;
        while (j < endLimit && source[j] !== '\n') j++;
        push('comment', source.slice(i, j), startLine);
        i = j;
        continue;
      }

      if (ch === "'" || ch === '"') {
        const quote = ch;
        let j = i + 1;
        while (j < endLimit) {
          if (source[j] === '\\') {
            j += 2;
            continue;
          }
          if (source[j] === quote) {
            j++;
            break;
          }
          j++;
        }
        push('string', source.slice(i, Math.min(j, endLimit)), startLine);
        i = Math.min(j, endLimit);
        continue;
      }

      // Luau backtick interpolated string: `prefix {expr} suffix`
      if (ch === '`') {
        let j = i + 1;
        let segStart = i;
        while (j < endLimit) {
          if (source[j] === '\\') {
            j += 2;
            continue;
          }
          if (source[j] === '`') {
            j++;
            push('interp_string', source.slice(segStart, j), startLine);
            segStart = j;
            break;
          }
          if (source[j] === '{') {
            push('interp_string', source.slice(segStart, j), line);
            push('symbol', '{', line);
            const afterExpr = scanRange(j + 1, endLimit, true);
            if (afterExpr < endLimit && source[afterExpr] === '}') {
              segStart = afterExpr; // includes closing '}' in the next interp_string segment
              j = afterExpr + 1;
              continue;
            }
            j = afterExpr;
            segStart = j;
            break;
          }
          j++;
        }
        if (segStart < j && j <= endLimit) {
          push('interp_string', source.slice(segStart, Math.min(j, endLimit)), line);
        }
        i = Math.min(j, endLimit);
        continue;
      }

      const longEnd = readLongBracket(source, i);
      if (longEnd !== null) {
        push('string', source.slice(i, longEnd), startLine);
        i = longEnd;
        continue;
      }

      if (isIdentStart(ch)) {
        let j = i + 1;
        while (j < endLimit && isIdent(source[j]!)) j++;
        const text = source.slice(i, j);
        push(KEYWORDS.has(text) ? 'keyword' : 'identifier', text, startLine);
        i = j;
        continue;
      }

      if (/[0-9]/.test(ch) || (ch === '.' && /[0-9]/.test(source[i + 1] ?? ''))) {
        const endNum = Math.min(readNumberLiteral(source, i), endLimit);
        push('number', source.slice(i, endNum), startLine);
        i = endNum;
        continue;
      }

      const multi = MULTI_CHAR_OPS.find((op) => source.startsWith(op, i));
      if (multi) {
        push('symbol', multi, startLine);
        i += multi.length;
        continue;
      }

      push('symbol', ch, startLine);
      i++;
    }

    return i;
  }

  scanRange(0, source.length, false);
  return tokens;
}
