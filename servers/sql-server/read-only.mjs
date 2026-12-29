// What a read-only SQL profile lets the built-in server run. The batch is judged by its words, with comments, strings
// and quoted names taken out, and it errs towards refusing; database.mjs also rolls back whatever does run. Neither
// replaces a database login that only has read permission, which is the sure limit.

// A batch may call a procedure without EXEC when the call is its first statement: it must start with one of these.
const FIRST = /^[\s;(]*(?:select|with|declare|set|if|print|use)(?![a-z0-9_])/;
const WRITES = /(?<![a-z_])(?:(?:insert|update|delete|merge|into|create|alter|drop|truncate|grant|revoke|deny|exec|execute|backup|restore|dbcc|kill|shutdown|reconfigure|bulk|writetext|updatetext|commit|rollback|save|checkpoint|setuser|revert|enable|disable|receive|send|conversation|dialog|add|openquery|openrowset|opendatasource|begin\s+(?:tran|transaction|distributed)|next\s+value\s+for)(?![a-z0-9_])|(?:sp|xp)_\w+)/;
// T-SQL ends a number where its digits end (`1DELETE` is `1` then `DELETE`), so numbers go before words are read.
const NUMBER = /(?<![a-z_@#0-9])(?:0x[0-9a-f]*|(?:\d+(?:\.\d*)?|\.\d+)(?:e[+-]?\d*)?)/g;

/** The batch without comments, strings and quoted names, or null when one of them is not closed. */
function bare(sql) {
  let out = '';
  for (let i = 0; i < sql.length;) {
    const two = sql.slice(i, i + 2);
    if (two === '--') {
      const end = sql.slice(i).search(/[\r\n]/);
      i = end < 0 ? sql.length : i + end;
    } else if (two === '/*') { // T-SQL comments nest
      let depth = 0;
      do {
        const x = sql.slice(i, i + 2);
        if (x === '/*') { depth++; i += 2; } else if (x === '*/') { depth--; i += 2; } else if (i < sql.length) i++; else return null;
      } while (depth);
    } else if (`'"[`.includes(sql[i])) {
      const close = sql[i] === '[' ? ']' : sql[i];
      let j = i + 1;
      for (;; j += 2) { // a doubled closing mark is part of the text
        j = sql.indexOf(close, j);
        if (j < 0) return null;
        if (sql[j + 1] !== close) break;
      }
      i = j + 1;
    } else {
      out += sql[i++];
      continue;
    }
    out += ' ';
  }
  return out;
}

/** Why a read-only profile must not run `sql`, or null when it may. */
export function refuseWrite(sql) {
  const text = bare(String(sql))?.toLowerCase().replace(NUMBER, ' ');
  if (text === undefined) return 'a comment, string or quoted name is not closed';
  const found = WRITES.exec(text)?.[0];
  if (found) return `"${found.replace(/\s+/g, ' ')}" can change data or run other code (a column or alias of that name goes in [brackets])`;
  return FIRST.test(text) ? null : 'a batch must start with SELECT, WITH, DECLARE, SET, IF, PRINT or USE';
}
