/**
 * Canonical JSON (SPEC §1.2). Keys sorted by UTF-16 code units, no whitespace,
 * strings escaped as by JSON.stringify, safe integers only. For this value space
 * the output is identical to RFC 8785 (JCS).
 */
export function canonicalize(value) {
  if (value === null) return 'null';
  switch (typeof value) {
    case 'boolean':
      return value ? 'true' : 'false';
    case 'string':
      if (!value.isWellFormed()) throw new TypeError('unpaired UTF-16 surrogate');
      return JSON.stringify(value);
    case 'number':
      if (!Number.isSafeInteger(value)) throw new TypeError('canonical JSON allows safe integers only');
      return String(value);
    case 'object': {
      if (Array.isArray(value)) return `[${value.map(canonicalize).join(',')}]`;
      const proto = Object.getPrototypeOf(value);
      if (proto !== Object.prototype && proto !== null) throw new TypeError('canonical JSON allows plain objects only');
      const keys = Object.keys(value).sort();
      for (const k of keys) if (!k.isWellFormed()) throw new TypeError('unpaired UTF-16 surrogate');
      return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalize(value[k])}`).join(',')}}`;
    }
    default:
      throw new TypeError(`canonical JSON cannot encode ${typeof value}`);
  }
}
