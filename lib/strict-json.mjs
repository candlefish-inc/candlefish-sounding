/** Bounded JSON decoding that preserves the distinction between one member and two. */
export function parseStrictJson(text, maxBytes = 4 * 1024 * 1024) {
  if (typeof text !== 'string' || text.length > maxBytes || Buffer.byteLength(text) > maxBytes) throw new RangeError('JSON exceeds size limit');
  let at = 0;
  let nodes = 0;
  // Even the densest JSON array needs two bytes per value, apart from its final value.
  // Scale the budget with the document limit so valid large manifests do not hit a smaller implicit cap.
  const maxNodes = Math.ceil(maxBytes / 2);
  const number = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;
  const bad = () => { throw new Error('Malformed JSON'); };
  const space = () => { while (/[\x20\t\r\n]/.test(text[at] || '\0')) at++; };
  const string = () => {
    const start = at++;
    while (at < text.length) {
      const c = text[at++];
      if (c === '\\') { at++; continue; }
      if (c !== '"') continue;
      const value = JSON.parse(text.slice(start, at));
      for (let i = 0; i < value.length; i++) {
        const n = value.charCodeAt(i);
        if (n >= 0xd800 && n <= 0xdbff) {
          const next = value.charCodeAt(++i);
          if (!(next >= 0xdc00 && next <= 0xdfff)) bad();
        } else if (n >= 0xdc00 && n <= 0xdfff) bad();
      }
      return value;
    }
    bad();
  };
  const value = (depth) => {
    if (depth > 64 || ++nodes > maxNodes) throw new RangeError('JSON exceeds complexity limit');
    space();
    const c = text[at];
    if (c === '"') return string();
    if (c === '{' || c === '[') {
      const object = c === '{', out = object ? {} : [], seen = new Set();
      const end = object ? '}' : ']';
      at++; space();
      if (text[at] === end) { at++; return out; }
      for (;;) {
        let key;
        if (object) {
          if (text[at] !== '"') bad();
          key = string();
          if (seen.has(key)) throw new Error('Duplicate JSON member');
          seen.add(key); space();
          if (text[at++] !== ':') bad();
        }
        const item = value(depth + 1);
        if (object) Object.defineProperty(out, key, { value: item, enumerable: true, writable: true, configurable: true });
        else out.push(item);
        space();
        if (text[at] === end) { at++; return out; }
        if (text[at++] !== ',') bad();
        space();
      }
    }
    for (const [word, v] of [['true', true], ['false', false], ['null', null]]) {
      if (text.startsWith(word, at)) { at += word.length; return v; }
    }
    number.lastIndex = at;
    const matched = number.exec(text);
    if (!matched) bad();
    at = number.lastIndex;
    const n = Number(matched[0]);
    if (!Number.isFinite(n)) bad();
    return n;
  };
  const result = value(0);
  space();
  if (at !== text.length) bad();
  return result;
}
