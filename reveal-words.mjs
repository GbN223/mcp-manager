// Aliases and masked tokens inside text an agent wrote. No imports: omp loads this with omp-reveal.mjs.

/** `t_…`, `c_…` (hidden names) and `NAME_…`, `PHONE_…` (masked values). */
export const REVEALABLE = /(?<![\p{L}\p{N}_])(?:(?:EMAIL|PHONE|NAME|ADDR|DOB|IDNO|CARD|VIN|BANK|PLATE|ACCT|SENS|PII)_(?:[0-9a-f]{16}|[0-9a-f]{10})|t_[0-9a-f]{10}|c_(?:[a-z]+_)?[0-9a-f]{10})(?![\p{L}\p{N}_])/giu;

/** `text` with every known alias and token replaced; `get(word in lower case)` gives the value, or nothing. */
export const revealText = (text, get) => text.replace(REVEALABLE, (word) => {
  const value = get(word.toLowerCase());
  // A pipe or line break inside a value would split a markdown table row.
  return value == null ? word : String(value).replace(/\r?\n/g, ' ').replaceAll('|', '\\|');
});
