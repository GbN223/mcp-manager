// Masking goes by column name, so `SELECT CCCD AS x` would drop the protection. This reads the names a SQL text gives
// to personal-data columns: `col AS x`, `col x`, `x = col`, and expressions built from them. Not a SQL parser: stored
// procedures, views, CTE column lists and the later branches of a UNION rename out of its sight (strict mode covers them).
const LEXEME = /--[^\r\n]*|\/\*[\s\S]*?\*\/|N?'(?:''|[^'])*'|\[(?:[^\]]|\]\])*\]|"(?:""|[^"])*"|[\p{L}_@#][\p{L}\p{N}_@#$]*|\d+(?:\.\d+)?|\S/gu;
const WORD = /^[\p{L}_@#]/u;
const LIST_END = new Set('from into where group order having union except intersect option for select insert update delete declare exec set begin if'.split(' '));
const NOT_ALIAS = new Set([...LIST_END, 'end', 'null', 'and', 'or', 'not', 'is', 'as', 'then', 'else', 'when', 'case']);

function tokenize(sql) {
  const out = [];
  for (const [t] of sql.matchAll(LEXEME)) {
    if (t.startsWith('--') || t.startsWith('/*')) continue;
    const literal = t.endsWith("'") && (t.startsWith("'") || t.startsWith("N'"));
    const quoted = t.startsWith('[') || t.startsWith('"');
    const name = quoted ? t.slice(1, -1) : WORD.test(t) && !literal ? t : null;
    out.push({ t, name, word: quoted || literal ? '' : t.toLowerCase(), text: literal ? t.slice(t.indexOf("'") + 1, -1) : name });
  }
  return out;
}

/** The items of the select list that starts after `tokens[at]` ("select"). */
function selectItems(tokens, at) {
  let i = at + 1;
  if (tokens[i]?.word === 'distinct' || tokens[i]?.word === 'all') i++;
  if (tokens[i]?.word === 'top') {
    i++;
    if (tokens[i]?.t === '(') { for (let depth = 0; i < tokens.length; i++) { if (tokens[i].t === '(') depth++; else if (tokens[i].t === ')' && !--depth) break; } }
    i++;
    while (['percent', 'with', 'ties'].includes(tokens[i]?.word)) i++;
  }
  const items = [];
  let item = [], depth = 0, cases = 0;
  for (; i < tokens.length; i++) {
    const tk = tokens[i];
    if (tk.t === '(') depth++;
    else if (tk.t === ')') { if (!depth) break; depth--; }
    else if (tk.word === 'case') cases++;
    else if (tk.word === 'end' && cases) cases--;
    else if (!depth && !cases) {
      if (tk.t === ',') { items.push(item); item = []; continue; }
      if (tk.t === ';' || LIST_END.has(tk.word)) break;
    }
    item.push(tk);
  }
  items.push(item);
  return items;
}

/** The output name of one select item and the tokens its value comes from, or null for a plain column. */
function aliasOf(item) {
  const n = item.length;
  if (!n) return null;
  if (n > 2 && item[0].name !== null && item[1].t === '=') return [item[0].name, item.slice(2)];
  const last = item[n - 1], prev = item[n - 2];
  if (n > 2 && prev.word === 'as' && last.text !== null) return [last.text, item.slice(0, -2)];
  if (n > 1 && last.text !== null && !NOT_ALIAS.has(last.word) && prev.t !== '.' && (prev.name !== null || prev.t === ')' || prev.text !== null || /^\d/.test(prev.t))) return [last.text, item.slice(0, -1)];
  if (item.every((tk, i) => (i % 2 ? tk.t === '.' : tk.name !== null))) return null;
  return ['', item]; // an unnamed expression
}

// XQuery inside a string literal reads a T-SQL column or variable: `sql:column("c.Email")`, `sql:variable("@e")`.
const XQUERY_REF = /sql:(?:column|variable)\s*\(\s*(?:"|'')?([^"')]+)/gi;
const XQUERY_COMMENT = /\(:(?:(?!\(:|:\))[\s\S])*:\)/g;

/** XQuery comments nest, so the innermost ones go first. */
function withoutComments(xquery) {
  for (let before; before !== xquery;) xquery = (before = xquery).replace(XQUERY_COMMENT, ' ');
  return xquery;
}

/** The names one token of an expression reads: itself, or those an XQuery literal refers to. */
function namesOf(tk, next) {
  if (tk.name !== null) return next?.t === '(' ? [] : [tk.name];
  if (tk.text === null) return [];
  return Array.from(withoutComments(tk.text).matchAll(XQUERY_REF), (m) => m[1].split('.').pop().replace(/[[\]]/g, '').trim());
}

/**
 * `SET @v = expr` and `DECLARE @v type = expr` name a value like an alias does (`SELECT @v = col` is a select item).
 * A comparison `@v = col` reads the same and only masks more.
 */
function assignments(tokens) {
  const out = [];
  tokens.forEach((tk, i) => {
    if (!tk.name?.startsWith('@')) return;
    let j = i + 1;
    if (tokens[j]?.word === 'as') j++;
    if (tokens[j]?.name) j++; // the declared type
    if (tokens[j]?.t === '(') { while (j < tokens.length && tokens[j].t !== ')') j++; j++; }
    if (tokens[j]?.t === '+') j++;
    if (tokens[j]?.t !== '=') return;
    const expr = [];
    for (let depth = 0; ++j < tokens.length;) {
      const next = tokens[j];
      if (next.t === '(') depth++;
      else if (next.t === ')') { if (!depth) break; depth--; }
      else if (!depth && (next.t === ',' || next.t === ';' || LIST_END.has(next.word))) break;
      expr.push(next);
    }
    out.push([tk.name, expr]);
  });
  return out;
}

const LENGTH_OF = new Set(['len', 'datalength']);

/**
 * Index of the `)` closing LEN(column) / DATALENGTH(column) at `i`, else 0. A length is not the value, but only of a
 * stored column: one the SQL itself `derived` (REPLICATE('a', Phone)) can carry the value as its length.
 */
function lengthEnd(expr, i, classify, derived) {
  if (!LENGTH_OF.has(expr[i].word) || expr[i - 1]?.t === '.' || expr[i + 1]?.t !== '(') return 0;
  let j = i + 2;
  while (expr[j + 1]?.t === '.') j += 2;
  const name = expr[j]?.name;
  if (!name || expr[j + 1]?.t !== ')' || name.startsWith('@') || derived.has(name.toLowerCase())) return 0;
  return classify(name) === 'secret' ? 0 : j + 1;
}

/** The kind the columns in `expr` give its result, or null. Counts, lengths and CASE conditions output no value of theirs. */
function kindOfExpr(expr, classify, derived) {
  if ((expr[0].word === 'count' || expr[0].word === 'count_big') && expr[1]?.t === '(') return null;
  const kinds = new Set();
  let condition = false;
  let skip = 0;
  expr.forEach((tk, i) => {
    if (i <= skip && skip) return;
    if ((skip = lengthEnd(expr, i, classify, derived))) return;
    if (tk.word === 'when') condition = true;
    else if (tk.word === 'then') condition = false;
    if (condition) return;
    for (const name of namesOf(tk, expr[i + 1])) {
      const kind = classify(name);
      if (kind) kinds.add(kind);
    }
  });
  if (kinds.has('secret')) return 'secret';
  return kinds.size > 1 ? 'pii' : (kinds.values().next().value ?? null);
}

/**
 * Lower-cased output name -> kind, for every alias (or unnamed expression, '') built from a column `classify` knows.
 * Aliases of aliases (CTEs, subqueries, variables) follow.
 */
export function aliasKinds(sql, classify) {
  const tokens = tokenize(sql);
  const items = tokens.flatMap((tk, i) => (tk.word === 'select' ? selectItems(tokens, i) : []));
  const aliases = [...items.map(aliasOf).filter(Boolean), ...assignments(tokens)];
  const out = new Map();
  const derived = new Set(aliases.map(([alias]) => alias.trim().toLowerCase()));
  const known = (name) => out.get(name.toLowerCase()) ?? classify(name);
  for (let pass = 0, grew = true; grew && pass < 5; pass++) {
    grew = false;
    for (const [alias, expr] of aliases) {
      const key = alias.trim().toLowerCase();
      const kind = !out.has(key) && expr.length && kindOfExpr(expr, known, derived);
      if (kind) { out.set(key, kind); grew = true; }
    }
  }
  return out;
}
