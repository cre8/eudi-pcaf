// Decoders of the report viewer: CBOR, JWS, SD-JWT, Token Status List, mdoc and the harness's artifact files, as plain
// trees the viewer renders. A classic script with one global (`PcafDecode`), no DOM access, so it also runs under
// node:vm in the tests. Nothing here verifies a signature: the viewer shows what an artifact contains, the verdicts come
// from the run. Every exported function catches its own errors; a decode error becomes a `{ $type: 'error' }` node or an
// `error` member of the result.
globalThis.PcafDecode = (() => {
  'use strict';

  // ------------------------------------------------------------------------------------------------ bytes and text

  const B64 = /^[A-Za-z0-9+/\-_]*={0,2}$/;

  /** Standard base64 (also accepts base64url characters, missing padding and white space); null when not base64. */
  function base64ToBytes(s) {
    try {
      const clean = String(s).replace(/\s+/g, '');
      if (!B64.test(clean) || clean.replace(/=+$/, '').length % 4 === 1) return null;
      const standard = clean.replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '');
      const padded = standard + '='.repeat((4 - (standard.length % 4)) % 4);
      if (typeof Uint8Array.fromBase64 === 'function') return Uint8Array.fromBase64(padded);
      const binary = atob(padded);
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
      return bytes;
    } catch {
      return null;
    }
  }

  /** base64url without padding (padding and standard base64 characters are tolerated); null when not base64. */
  const base64urlToBytes = (s) => base64ToBytes(s);

  function bytesToBase64url(bytes) {
    let binary = '';
    for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  const HEX = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, '0'));

  /** Lower-case hex of the first `max` bytes (all when `max` is not given). */
  function bytesToHex(bytes, max) {
    if (!bytes || typeof bytes.length !== 'number') return '';
    const n = typeof max === 'number' && max >= 0 ? Math.min(max, bytes.length) : bytes.length;
    let out = '';
    for (let i = 0; i < n; i++) out += HEX[bytes[i]];
    return out;
  }

  /** The bytes as UTF-8 text, or null when they are not valid UTF-8. */
  function utf8(bytes) {
    try {
      return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
    } catch {
      return null;
    }
  }

  const ascii = (text) => new TextEncoder().encode(text);

  /** Decompresses with DecompressionStream; rejects when the data is invalid or the output exceeds `maxBytes`. */
  async function decompress(bytes, format, maxBytes) {
    const reader = new Blob([toBytes(bytes)]).stream().pipeThrough(new DecompressionStream(format)).getReader();
    const parts = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (typeof maxBytes === 'number' && total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new Error(`decompresses to more than ${maxBytes} bytes`);
      }
      parts.push(value);
    }
    const out = new Uint8Array(total);
    let offset = 0;
    for (const p of parts) out.set(p, offset), (offset += p.length);
    return out;
  }

  /** gzip (RFC 1952); the promise rejects when the data is not gzip or inflates to more than `maxBytes`. */
  const gunzip = (bytes, maxBytes) => decompress(bytes, 'gzip', maxBytes);
  /** ZLIB-wrapped DEFLATE (RFC 1950), as Token Status List compresses `lst`; rejects like `gunzip`. */
  const inflate = (bytes, maxBytes) => decompress(bytes, 'deflate', maxBytes);

  /** The largest decompressed status list the viewer reads (a decompression bomb stops here). */
  const MAX_STATUS_LIST_BYTES = 16 * 1024 * 1024;

  const HASHES = { 'sha-1': 'SHA-1', 'sha-256': 'SHA-256', 'sha-384': 'SHA-384', 'sha-512': 'SHA-512' };

  /** Digest with WebCrypto; null when `crypto.subtle` is missing (insecure context) or the algorithm is unknown. */
  async function digest(name, bytes) {
    const subtle = globalThis.crypto && globalThis.crypto.subtle;
    const alg = HASHES[String(name).toLowerCase()];
    if (!subtle || !alg) return null;
    return new Uint8Array(await subtle.digest(alg, bytes));
  }

  const message = (error) => (error && error.message) || String(error);

  // ------------------------------------------------------------------------------------------------ CBOR

  /** Internal CBOR values: maps keep their entries in order, tags keep the bytes they were encoded as. */
  class CMap {
    constructor() {
      this.entries = [];
    }
  }
  class CTag {
    constructor(tag, value, raw) {
      this.tag = tag;
      this.value = value;
      this.raw = raw;
    }
  }
  class CSimple {
    constructor(value) {
      this.value = value;
    }
  }
  const UNDEFINED = Object.freeze({ undefinedValue: true });

  class CborError extends Error {
    constructor(text, offset) {
      super(`${text} at byte offset ${offset}`);
      this.offset = offset;
    }
  }

  const MAX_DEPTH = 256;

  function halfToNumber(half) {
    const exponent = (half >> 10) & 0x1f;
    const fraction = half & 0x3ff;
    const sign = half & 0x8000 ? -1 : 1;
    if (exponent === 0) return sign * 2 ** -14 * (fraction / 1024);
    if (exponent === 31) return fraction ? NaN : sign * Infinity;
    return sign * 2 ** (exponent - 15) * (1 + fraction / 1024);
  }

  /**
   * Decodes one CBOR data item (RFC 8949) into internal values. `stack` collects the containers being filled, so that
   * on an error the outermost one is the partial result.
   */
  function parseCbor(bytes, stack) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    let pos = 0;
    const need = (n, at) => {
      if (pos + n > bytes.length) throw new CborError(`unexpected end of data (${n} more bytes needed, ${bytes.length - pos} left)`, at);
    };
    const argument = (info, at) => {
      if (info < 24) return info;
      if (info === 24) return need(1, at), bytes[pos++];
      if (info === 25) return need(2, at), (pos += 2), view.getUint16(pos - 2);
      if (info === 26) return need(4, at), (pos += 4), view.getUint32(pos - 4);
      if (info === 27) {
        need(8, at);
        pos += 8;
        const big = view.getBigUint64(pos - 8);
        return big <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(big) : big;
      }
      throw new CborError(`reserved additional information ${info}`, at);
    };
    const length = (value, at) => {
      if (typeof value === 'bigint' || value > bytes.length - pos) throw new CborError(`length ${value} exceeds the ${bytes.length - pos} bytes left`, at);
      return value;
    };
    const text = (chunk, at) => {
      const decoded = utf8(chunk);
      if (decoded === null) throw new CborError('text string is not valid UTF-8', at);
      return decoded;
    };
    const isBreak = () => pos < bytes.length && bytes[pos] === 0xff;

    function chunks(major, at) {
      const parts = [];
      for (;;) {
        need(1, at);
        if (bytes[pos] === 0xff) return pos++, parts;
        const start = pos;
        const head = bytes[pos++];
        if (head >> 5 !== major || (head & 0x1f) === 31) throw new CborError('chunk of an indefinite-length string has the wrong type', start);
        const n = length(argument(head & 0x1f, start), start);
        parts.push(bytes.subarray(pos, pos + n));
        pos += n;
      }
    }

    function item(depth) {
      if (depth > MAX_DEPTH) throw new CborError(`nesting deeper than ${MAX_DEPTH}`, pos);
      const start = pos;
      need(1, start);
      const head = bytes[pos++];
      const major = head >> 5;
      const info = head & 0x1f;
      const indefinite = info === 31;
      if (indefinite && (major < 2 || major === 6)) throw new CborError(`indefinite length is not allowed for major type ${major}`, start);
      if (indefinite && major === 7) throw new CborError('unexpected break', start);
      switch (major) {
        case 0:
          return argument(info, start);
        case 1: {
          const n = argument(info, start);
          return typeof n === 'bigint' ? -1n - n : -1 - n;
        }
        case 2: {
          if (indefinite) {
            const parts = chunks(2, start);
            const out = new Uint8Array(parts.reduce((sum, p) => sum + p.length, 0));
            let offset = 0;
            for (const p of parts) out.set(p, offset), (offset += p.length);
            return out;
          }
          const n = length(argument(info, start), start);
          pos += n;
          return bytes.slice(pos - n, pos);
        }
        case 3: {
          if (indefinite) return chunks(3, start).map((p) => text(p, start)).join('');
          const n = length(argument(info, start), start);
          pos += n;
          return text(bytes.subarray(pos - n, pos), start);
        }
        case 4: {
          const array = [];
          stack.push(array);
          if (indefinite) {
            for (;;) {
              need(1, start);
              if (isBreak()) break;
              array.push(item(depth + 1));
            }
            pos++;
          } else {
            const n = argument(info, start);
            if (typeof n === 'bigint' || n > bytes.length - pos) throw new CborError(`array of ${n} items exceeds the ${bytes.length - pos} bytes left`, start);
            for (let i = 0; i < n; i++) array.push(item(depth + 1));
          }
          stack.pop();
          return array;
        }
        case 5: {
          const map = new CMap();
          stack.push(map);
          const add = () => {
            const entry = [item(depth + 1)];
            map.entries.push(entry);
            entry.push(item(depth + 1));
          };
          if (indefinite) {
            for (;;) {
              need(1, start);
              if (isBreak()) break;
              add();
            }
            pos++;
          } else {
            const n = argument(info, start);
            if (typeof n === 'bigint' || n * 2 > bytes.length - pos) throw new CborError(`map of ${n} entries exceeds the ${bytes.length - pos} bytes left`, start);
            for (let i = 0; i < n; i++) add();
          }
          stack.pop();
          return map;
        }
        case 6: {
          const tag = argument(info, start);
          const holder = new CTag(typeof tag === 'bigint' ? tag.toString() : tag, undefined, undefined);
          stack.push(holder);
          holder.value = item(depth + 1);
          holder.raw = bytes.subarray(start, pos);
          stack.pop();
          return holder;
        }
        default: {
          if (info === 20) return false;
          if (info === 21) return true;
          if (info === 22) return null;
          if (info === 23) return UNDEFINED;
          if (info === 24) {
            need(1, start);
            // RFC 8949 section 3.3: simple values below 32 have only the one-byte form.
            if (bytes[pos] < 32) throw new CborError(`simple value ${bytes[pos]} in the two-byte form is not well-formed`, start);
            return new CSimple(bytes[pos++]);
          }
          if (info === 25) return need(2, start), (pos += 2), halfToNumber(view.getUint16(pos - 2));
          if (info === 26) return need(4, start), (pos += 4), view.getFloat32(pos - 4);
          if (info === 27) return need(8, start), (pos += 8), view.getFloat64(pos - 8);
          if (info < 20) return new CSimple(info);
          throw new CborError(`reserved simple value encoding ${info}`, start);
        }
      }
    }

    const value = item(0);
    return { value, end: pos };
  }

  /** Decodes CBOR into internal values; throws a CborError. Trailing bytes are an error. */
  function cborValue(bytes) {
    const result = parseCbor(bytes, []);
    if (result.end !== bytes.length) throw new CborError(`${bytes.length - result.end} trailing bytes after the data item`, result.end);
    return result.value;
  }

  /** A key that is equal for equal CBOR values, to find duplicate map keys. */
  function keyId(value) {
    if (value instanceof Uint8Array) return `b:${bytesToHex(value)}`;
    if (typeof value === 'string') return `s:${value}`;
    if (typeof value === 'number') return Number.isNaN(value) ? 'n:NaN' : `n:${Object.is(value, -0) ? '-0' : value}`;
    if (typeof value === 'bigint') return `n:${value}`;
    if (value === null || typeof value === 'boolean') return `p:${value}`;
    if (value === UNDEFINED) return 'u';
    if (value instanceof CSimple) return `x:${value.value}`;
    if (value instanceof CTag) return `t:${value.tag}(${keyId(value.value)})`;
    if (Array.isArray(value)) return `a:[${value.map(keyId).join(',')}]`;
    if (value instanceof CMap) return `m:{${value.entries.map(([k, v]) => `${keyId(k)}:${keyId(v)}`).join(',')}}`;
    return `?:${String(value)}`;
  }

  /** The tree form of an internal value (see the viewer spec: plain JSON plus `$type` markers). */
  function toTree(value, depth = 0) {
    if (depth > MAX_DEPTH + 2) return { $type: 'error', message: 'nesting too deep to show', offset: 0 };
    if (value === null || typeof value === 'boolean' || typeof value === 'string') return value;
    if (typeof value === 'number') {
      if (Number.isNaN(value)) return { $type: 'float', value: 'NaN' };
      if (value === Infinity) return { $type: 'float', value: 'Infinity' };
      if (value === -Infinity) return { $type: 'float', value: '-Infinity' };
      return value;
    }
    if (typeof value === 'bigint') return { $type: 'bigint', value: value.toString() };
    if (value === UNDEFINED || value === undefined) return { $type: 'undefined' };
    if (value instanceof Uint8Array) return { $type: 'bytes', length: value.length, hex: bytesToHex(value, 64) };
    if (value instanceof CSimple) return { $type: 'simple', value: value.value };
    if (Array.isArray(value)) return value.map((v) => toTree(v, depth + 1));
    if (value instanceof CTag) {
      if (value.tag === 24 && value.value instanceof Uint8Array) {
        try {
          return { $type: 'embedded', value: toTree(cborValue(value.value), depth + 1) };
        } catch (error) {
          return { $type: 'embedded', value: { $type: 'error', message: message(error), offset: error.offset ?? 0 } };
        }
      }
      return { $type: 'tag', tag: value.tag, value: toTree(value.value, depth + 1) };
    }
    if (value instanceof CMap) {
      const seen = new Set();
      const duplicates = [];
      let plain = true;
      value.entries.forEach(([key], index) => {
        if (typeof key !== 'string' || key === '$type') plain = false;
        const id = keyId(key);
        if (seen.has(id)) duplicates.push(index);
        seen.add(id);
      });
      if (plain && duplicates.length === 0) return Object.fromEntries(value.entries.map(([k, v]) => [k, toTree(v, depth + 1)]));
      return { $type: 'map', entries: value.entries.map(([k, v]) => [toTree(k, depth + 1), toTree(v, depth + 1)]), duplicates };
    }
    return String(value);
  }

  /** Decodes CBOR to a tree; never throws: an error is `{ $type: 'error', message, offset, partial? }`. */
  function decodeCbor(input) {
    const stack = [];
    try {
      const bytes = toBytes(input);
      const result = parseCbor(bytes, stack);
      if (result.end !== bytes.length) {
        return {
          $type: 'error',
          message: `${bytes.length - result.end} trailing bytes after the data item at byte offset ${result.end}`,
          offset: result.end,
          partial: toTree(result.value),
        };
      }
      return toTree(result.value);
    } catch (error) {
      const out = { $type: 'error', message: message(error), offset: error.offset ?? 0 };
      if (stack.length) {
        try {
          out.partial = toTree(stack[0]);
        } catch {
          /* no partial result */
        }
      }
      return out;
    }
  }

  function toBytes(input) {
    if (input instanceof Uint8Array) return input;
    if (input instanceof ArrayBuffer) return new Uint8Array(input);
    if (ArrayBuffer.isView(input)) return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
    if (typeof input === 'string') return ascii(input);
    return new Uint8Array(0);
  }

  /** Map lookup in internal values: by text key or integer label. */
  function get(map, key) {
    if (!(map instanceof CMap)) return undefined;
    for (const [k, v] of map.entries) if (k === key) return v;
    return undefined;
  }
  const untag = (value) => (value instanceof CTag ? value.value : value);

  /**
   * Reads a COSE_Sign1 / COSE_Mac0 (tagged or not); throws when the value is not one. A CWT may carry the CWT tag 61
   * around the COSE tag (RFC 8392 section 6); it is removed first.
   */
  function readCose(outer) {
    const value = outer instanceof CTag && outer.tag === 61 ? outer.value : outer;
    const array = untag(value);
    if (!Array.isArray(array) || array.length !== 4) throw new Error('not a COSE structure: expected an array of four');
    const [protectedBytes, unprotected, payload, signature] = array;
    if (!(protectedBytes instanceof Uint8Array)) throw new Error('the COSE protected header is not a byte string');
    let protectedHeader = new CMap();
    let protectedError;
    if (protectedBytes.length) {
      try {
        protectedHeader = cborValue(protectedBytes);
      } catch (error) {
        protectedError = message(error);
      }
    }
    return {
      tag: value instanceof CTag ? value.tag : undefined,
      protectedBytes,
      protectedHeader,
      protectedError,
      unprotected,
      payload,
      signature,
    };
  }

  const COSE_LABELS = { 1: 'alg', 2: 'crit', 3: 'content type', 4: 'kid', 16: 'typ', 33: 'x5chain', 34: 'x5t' };
  const COSE_ALGS = { '-7': 'ES256', '-35': 'ES384', '-36': 'ES512', '-47': 'ES256K', '-8': 'EdDSA', '-9': 'ESP256', '-51': 'ESP384', 5: 'HMAC 256/256' };
  const CWT_LABELS = { 1: 'iss', 2: 'sub', 3: 'aud', 4: 'exp', 5: 'nbf', 6: 'iat', 7: 'cti', 8: 'cnf', 65530: 'identifier_list', 65533: 'status_list', 65534: 'ttl' };

  /** A map with integer labels as a plain object with `name (label)` keys, for reading; other maps as their tree. */
  function labelled(map, labels) {
    if (!(map instanceof CMap)) return toTree(map);
    const ids = map.entries.map(([k]) => keyId(k));
    // A text key `$type` would make the object read as a decoder marker; toTree shows such a map as a `map` node.
    if (new Set(ids).size !== ids.length || map.entries.some(([k]) => k === '$type')) return toTree(map);
    const out = {};
    for (const [k, v] of map.entries) {
      const name = typeof k === 'number' && labels[k] ? `${labels[k]} (${k})` : typeof k === 'string' ? k : JSON.stringify(toTree(k));
      Object.defineProperty(out, name, { value: toTree(v), enumerable: true, writable: true, configurable: true });
    }
    return out;
  }

  function x5chainCount(header) {
    const value = get(header, 33);
    if (value instanceof Uint8Array) return 1;
    if (Array.isArray(value)) return value.length;
    return 0;
  }

  // ------------------------------------------------------------------------------------------------ JOSE

  const JWS_SHAPE = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*$/;
  const JWE_SHAPE = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*$/;

  /**
   * The member names that occur more than once in one object of the JSON text `text`, which must be valid JSON.
   * JSON.parse keeps the last of them silently; RFC 7515 section 4 and RFC 8259 section 4 make them an error to report.
   */
  function duplicateMembers(text) {
    const found = new Set();
    const stack = [];
    let expectKey = false;
    for (let i = 0; i < text.length; i++) {
      const c = text[i];
      if (c === '"') {
        let j = i + 1;
        while (j < text.length && text[j] !== '"') j += text[j] === '\\' ? 2 : 1;
        if (expectKey) {
          const keys = stack[stack.length - 1];
          let key;
          try {
            key = JSON.parse(text.slice(i, j + 1));
          } catch {
            key = text.slice(i + 1, j);
          }
          if (keys.has(key)) found.add(key);
          else keys.add(key);
          expectKey = false;
        }
        i = j;
      } else if (c === '{') {
        stack.push(new Set());
        expectKey = true;
      } else if (c === '[') stack.push(null);
      else if (c === '}' || c === ']') {
        stack.pop();
        expectKey = false;
      } else if (c === ',') expectKey = stack.length > 0 && stack[stack.length - 1] !== null;
    }
    return [...found];
  }

  /** JSON.parse, with a warning naming `what` in `warnings` (when given) for every duplicate member name. */
  function parseJson(text, what, warnings) {
    const value = JSON.parse(text);
    if (warnings && value !== null && typeof value === 'object') {
      for (const name of duplicateMembers(text)) warnings.push(`${what} has the member ${JSON.stringify(name)} more than once (only the last is shown)`);
    }
    return value;
  }

  function jsonSegment(segment, what, warnings) {
    const bytes = base64urlToBytes(segment);
    if (!bytes) throw new Error('not base64url');
    const text = utf8(bytes);
    if (text === null) throw new Error('not UTF-8');
    return parseJson(text, what, warnings);
  }

  /**
   * A JSON value as a tree: an object with an own `$type` member would read as a decoder marker, so it becomes a `map`
   * node with its members as entries.
   */
  function jsonTree(value, depth = 0) {
    if (value === null || typeof value !== 'object') return value;
    if (depth > MAX_DEPTH + 2) return { $type: 'error', message: 'nesting too deep to show', offset: 0 };
    if (Array.isArray(value)) return value.map((v) => jsonTree(v, depth + 1));
    const entries = Object.keys(value).map((k) => [k, jsonTree(value[k], depth + 1)]);
    if (Object.prototype.hasOwnProperty.call(value, '$type')) return { $type: 'map', entries, duplicates: [] };
    return Object.fromEntries(entries);
  }

  const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

  function looksLikeJws(s) {
    try {
      const text = String(s).trim();
      if (!JWS_SHAPE.test(text)) return false;
      return isObject(jsonSegment(text.split('.')[0]));
    } catch {
      return false;
    }
  }

  function looksLikeSdJwt(s) {
    try {
      const text = String(s).trim();
      if (!text.includes('~')) return false;
      const parts = text.split('~');
      if (!looksLikeJws(parts[0])) return false;
      return parts.slice(1, -1).every((p) => /^[A-Za-z0-9_-]*$/.test(p)) && (parts[parts.length - 1] === '' || JWS_SHAPE.test(parts[parts.length - 1]));
    } catch {
      return false;
    }
  }

  /**
   * A compact JWS as read: header, payload (JSON, else text, else bytes; `binary` when bytes) and the signature length;
   * a JWE: its header. `warnings` lists duplicate member names.
   */
  function readJws(text) {
    const warnings = [];
    const result = readJwsParts(text, warnings);
    if (warnings.length) result.warnings = warnings;
    return result;
  }

  function readJwsParts(text, warnings) {
    try {
      const compact = String(text).trim();
      const parts = compact.split('.');
      if (parts.length === 5) {
        if (!JWE_SHAPE.test(compact)) return { error: 'not a compact JWE: a segment is not base64url' };
        try {
          return { jwe: true, header: jsonSegment(parts[0], 'the JWE header', warnings) };
        } catch (error) {
          return { error: `the JWE header is not JSON: ${message(error)}` };
        }
      }
      if (parts.length !== 3) return { error: `not a compact JWS: ${parts.length} parts separated by dots, expected 3` };
      if (!JWS_SHAPE.test(compact)) {
        const bad = parts.findIndex((p, i) => !(i === 0 ? /^[A-Za-z0-9_-]+$/ : /^[A-Za-z0-9_-]*$/).test(p));
        return { error: `not a compact JWS: segment ${bad + 1} is not base64url` };
      }
      let header;
      try {
        header = jsonSegment(parts[0], 'the JWS header', warnings);
      } catch (error) {
        return { error: `the JWS header is not JSON: ${message(error)}` };
      }
      const payloadBytes = base64urlToBytes(parts[1]);
      if (!payloadBytes) return { header, error: 'the JWS payload is not base64url' };
      const payloadText = utf8(payloadBytes);
      let payload;
      if (payloadText === null) return { header, payload: toTree(payloadBytes), binary: true, signatureLength: signatureLength(parts[2]) };
      try {
        payload = parseJson(payloadText, 'the JWS payload', warnings);
      } catch {
        payload = payloadText;
      }
      return { header, payload, signatureLength: signatureLength(parts[2]) };
    } catch (error) {
      return { error: message(error) };
    }
  }

  function signatureLength(segment) {
    const signature = base64urlToBytes(segment);
    return signature ? signature.length : 0;
  }

  /** A JWS read by readJws with its header and JSON payload as trees (see jsonTree), for showing. */
  function jwsTree(jws) {
    const out = { ...jws };
    delete out.binary;
    if ('header' in out) out.header = jsonTree(out.header);
    if ('payload' in out && !jws.binary) out.payload = jsonTree(out.payload);
    return out;
  }

  /** A compact JWS: header, payload (JSON, else text, else bytes) and the signature length; a JWE: its header. */
  function decodeJws(text) {
    return jwsTree(readJws(text));
  }

  // ------------------------------------------------------------------------------------------------ SD-JWT

  const pathKey = (path, name) => (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(name) ? `${path}.${name}` : `${path}[${JSON.stringify(name)}]`);

  /**
   * An SD-JWT (RFC 9901): the issuer-signed JWT, its disclosures with their digests and where the payload references
   * them, the KB-JWT and its `sd_hash`, and the claims with the disclosures put in place.
   */
  async function decodeSdJwt(text) {
    const warnings = [];
    try {
      const compact = String(text).trim();
      const parts = compact.split('~');
      const issuerJwt = readJws(parts[0]);
      const last = parts[parts.length - 1];
      const hasKb = parts.length > 1 && last !== '';
      const encodedDisclosures = parts.slice(1, hasKb ? -1 : parts.length).filter((p, i, all) => p !== '' || i < all.length - 1);
      let kbJwt = null;
      if (hasKb) {
        const kb = readJws(last);
        kbJwt = kb.error ? { error: kb.error } : { header: kb.header, payload: kb.binary ? null : kb.payload };
        for (const w of kb.warnings || []) warnings.push(`KB-JWT: ${w}`);
      }
      if (parts.length === 1) warnings.push('no ~ separator: not an SD-JWT');
      const payload = isObject(issuerJwt.payload) && !issuerJwt.binary ? issuerJwt.payload : {};
      if (issuerJwt.error) warnings.push(`issuer-signed JWT: ${issuerJwt.error}`);
      for (const w of issuerJwt.warnings || []) warnings.push(`issuer-signed JWT: ${w}`);
      const alg = typeof payload._sd_alg === 'string' ? payload._sd_alg : 'sha-256';
      const canHash = Boolean(globalThis.crypto && globalThis.crypto.subtle);
      if (!canHash) warnings.push('crypto.subtle is not available (open the report over https or from file://): disclosure digests are not computed');
      else if (!HASHES[alg.toLowerCase()]) warnings.push(`_sd_alg ${alg} is not supported here: disclosure digests are not computed`);

      const disclosures = [];
      const byDigest = new Map();
      // The element count of each well-formed disclosure: 3 for an object property, 2 for an array element.
      const shape = new Map();
      for (const encoded of encodedDisclosures) {
        const entry = { encoded, salt: null, name: null, value: null, digest: null, referencedAt: null, duplicate: false };
        try {
          const elements = jsonSegment(encoded, `disclosure ${disclosures.length + 1}`, warnings);
          if (!Array.isArray(elements) || (elements.length !== 2 && elements.length !== 3)) entry.error = 'not a JSON array of 2 or 3 elements';
          else if (elements.length === 3) {
            [entry.salt, entry.name, entry.value] = elements;
            shape.set(entry, 3);
            // RFC 9901 section 4.2.1: the claim name is a string and not one of the names SD-JWT reserves.
            if (typeof entry.name !== 'string') entry.error = 'the claim name is not a string';
            else if (entry.name === '_sd' || entry.name === '...') entry.error = `the claim name ${JSON.stringify(entry.name)} is reserved and must not be disclosed`;
          } else {
            [entry.salt, entry.value] = elements;
            shape.set(entry, 2);
          }
        } catch (error) {
          entry.error = `not a disclosure: ${message(error)}`;
        }
        const hash = canHash ? await digest(alg, ascii(encoded)) : null;
        entry.digest = hash ? bytesToBase64url(hash) : null;
        if (entry.digest !== null) {
          if (byDigest.has(entry.digest)) entry.duplicate = true;
          else byDigest.set(entry.digest, entry);
        }
        disclosures.push(entry);
      }

      // Walk the payload and every disclosed value it reaches; put disclosed claims in place.
      const referencedTwice = new Set();
      const reconstruct = (value, path, depth) => {
        if (depth > 64) return value;
        if (Array.isArray(value)) {
          const out = [];
          value.forEach((element, i) => {
            if (isObject(element) && Object.keys(element).length === 1 && typeof element['...'] === 'string') {
              const target = byDigest.get(element['...']);
              const at = `${path}[${i}]`;
              if (!target) return;
              if (target.referencedAt !== null) return void referencedTwice.add(target.digest);
              target.referencedAt = at;
              if (shape.get(target) === 3) {
                target.error = target.error || `a disclosure of 3 elements (an object property) is referenced from the array at ${at}`;
                return;
              }
              if (target.error) return;
              out.push(reconstruct(target.value, at, depth + 1));
            } else out.push(reconstruct(element, `${path}[${i}]`, depth + 1));
          });
          return out;
        }
        if (!isObject(value)) return value;
        const out = {};
        for (const [key, member] of Object.entries(value)) {
          if (key === '_sd' && Array.isArray(member)) continue;
          if (key === '_sd_alg' && depth === 0) continue;
          Object.defineProperty(out, key, { value: reconstruct(member, pathKey(path, key), depth + 1), enumerable: true, writable: true, configurable: true });
        }
        if (Array.isArray(value._sd)) {
          value._sd.forEach((d, i) => {
            const target = typeof d === 'string' ? byDigest.get(d) : undefined;
            if (!target) return;
            if (target.referencedAt !== null) return void referencedTwice.add(target.digest);
            target.referencedAt = `${path}._sd[${i}]`;
            if (shape.get(target) === 2) {
              target.error = target.error || `a disclosure of 2 elements (an array element) is referenced from ${path}._sd`;
              return;
            }
            if (target.error) return;
            if (Object.prototype.hasOwnProperty.call(out, target.name)) warnings.push(`disclosure of ${target.name} at ${path} collides with a claim of the same name`);
            Object.defineProperty(out, target.name, {
              value: reconstruct(target.value, pathKey(path, target.name), depth + 1),
              enumerable: true,
              writable: true,
              configurable: true,
            });
          });
        }
        return out;
      };
      const claims = reconstruct(payload, '$', 0);

      for (const d of referencedTwice) warnings.push(`digest ${d} is referenced more than once`);
      const hashed = canHash && HASHES[alg.toLowerCase()];
      disclosures.forEach((d, i) => {
        if (d.error) warnings.push(`disclosure ${i + 1}: ${d.error}`);
        else if (!hashed) return;
        else if (d.duplicate) warnings.push(`disclosure ${i + 1}${d.name !== null ? ` (${d.name})` : ''} is a duplicate of an earlier one`);
        else if (d.referencedAt === null) warnings.push(`disclosure ${i + 1}${d.name !== null ? ` (${d.name})` : ''} is not referenced by the payload`);
      });
      for (const d of disclosures) {
        d.salt = jsonTree(d.salt);
        d.name = jsonTree(d.name);
        d.value = jsonTree(d.value);
      }
      const result = { issuerJwt: jwsTree(issuerJwt), disclosures, kbJwt: kbJwt && !kbJwt.error ? { header: jsonTree(kbJwt.header), payload: jsonTree(kbJwt.payload) } : kbJwt, claims: jsonTree(claims), warnings };
      if (kbJwt && isObject(kbJwt.payload) && kbJwt.payload.sd_hash !== undefined) {
        const presented = compact.slice(0, compact.lastIndexOf('~') + 1);
        const hash = canHash ? await digest(alg, ascii(presented)) : null;
        const computed = hash ? bytesToBase64url(hash) : null;
        result.sdHash = { expected: kbJwt.payload.sd_hash, computed, match: computed !== null && computed === kbJwt.payload.sd_hash };
        if (computed !== null && !result.sdHash.match) warnings.push('the sd_hash of the KB-JWT does not match the presented SD-JWT');
      }
      if (issuerJwt.error) result.error = issuerJwt.error;
      return result;
    } catch (error) {
      return { error: message(error), issuerJwt: null, disclosures: [], kbJwt: null, claims: null, warnings };
    }
  }

  // ------------------------------------------------------------------------------------------------ Token Status List

  /**
   * A status list (Token Status List section 4): from a Status List Token in JWT (`kind` 'jwt', text) or CWT (`kind`
   * 'cwt', bytes) format, or from a bare `status_list` (JSON `{bits, lst}` or the CBOR map).
   */
  async function statusList(input, kind) {
    try {
      let list;
      let lst;
      if (kind === 'cwt') {
        const bytes = toBytes(input);
        const value = cborValue(bytes);
        if (value instanceof CMap && get(value, 'lst') !== undefined) list = value;
        else {
          const cose = readCose(value);
          if (!(cose.payload instanceof Uint8Array)) throw new Error('the COSE_Sign1 has no payload');
          const claims = cborValue(cose.payload);
          list = get(claims, 65533);
          if (!(list instanceof CMap)) throw new Error('the claims have no status_list (65533)');
        }
        lst = get(list, 'lst');
        if (!(lst instanceof Uint8Array)) throw new Error('lst is not a byte string');
        list = { bits: get(list, 'bits'), lst };
      } else {
        const text = typeof input === 'string' ? input : utf8(toBytes(input));
        if (text === null) throw new Error('the token is not UTF-8 text');
        let bare;
        try {
          bare = JSON.parse(text);
        } catch {
          bare = undefined;
        }
        if (isObject(bare) && bare.lst !== undefined) list = bare;
        else {
          const jws = readJws(text);
          if (jws.error) throw new Error(jws.error);
          if (!isObject(jws.payload) || !isObject(jws.payload.status_list)) throw new Error('the payload has no status_list');
          list = jws.payload.status_list;
        }
        if (typeof list.lst !== 'string' || !/^[A-Za-z0-9_-]*$/.test(list.lst)) throw new Error('lst is not base64url');
        lst = base64urlToBytes(list.lst);
        list = { bits: list.bits, lst };
      }
      const bits = list.bits;
      if (![1, 2, 4, 8].includes(bits)) throw new Error(`bits ${JSON.stringify(toTree(bits))} is not 1, 2, 4 or 8`);
      let decoded;
      try {
        decoded = await inflate(list.lst, MAX_STATUS_LIST_BYTES);
      } catch (error) {
        const text = message(error);
        throw new Error(/^decompresses/.test(text) ? `lst ${text}` : `lst is not valid ZLIB data${/^\w*Error$/.test(text) ? '' : `: ${text}`}`);
      }
      const length = (decoded.length * 8) / bits;
      const mask = (1 << bits) - 1;
      const valueAt = (idx) => {
        if (!Number.isInteger(idx) || idx < 0 || idx >= length) return undefined;
        return (decoded[Math.floor((idx * bits) / 8)] >> ((idx * bits) % 8)) & mask;
      };
      const byteCounts = new Array(256).fill(0);
      for (const b of decoded) byteCounts[b]++;
      const counts = new Map();
      byteCounts.forEach((count, b) => {
        if (!count) return;
        for (let shift = 0; shift < 8; shift += bits) {
          const v = (b >> shift) & mask;
          counts.set(v, (counts.get(v) || 0) + count);
        }
      });
      const histogram = {};
      for (const v of [...counts.keys()].sort((a, b) => a - b)) histogram[v] = counts.get(v);
      /** The first `max` entries with a non-zero status, as [idx, value]; skips zero bytes, so a mostly-VALID list is cheap. */
      const nonZero = (max) => {
        const found = [];
        for (let b = 0; b < decoded.length && found.length < max; b++) {
          if (!decoded[b]) continue;
          for (let shift = 0; shift < 8 && found.length < max; shift += bits) {
            const v = (decoded[b] >> shift) & mask;
            if (v) found.push([(b * 8 + shift) / bits, v]);
          }
        }
        return found;
      };
      return { bits, length, bytes: decoded.length, compressedBytes: list.lst.length, histogram, valueAt, nonZero };
    } catch (error) {
      return { error: message(error) };
    }
  }

  const STATUS_NAMES = { 0: 'VALID', 1: 'INVALID', 2: 'SUSPENDED' };
  const statusName = (v) => `0x${v.toString(16).padStart(2, '0')}${STATUS_NAMES[v] ? ` (${STATUS_NAMES[v]})` : ''}`;

  // ------------------------------------------------------------------------------------------------ times

  function timeRow(label, value, runStartedAt) {
    let date;
    if (typeof value === 'number' && Number.isFinite(value)) date = new Date(value * 1000);
    else if (value instanceof CTag && value.tag === 1 && typeof value.value === 'number') date = new Date(value.value * 1000);
    else if (value instanceof CTag && value.tag === 0 && typeof value.value === 'string') date = new Date(value.value);
    else if (typeof value === 'string') date = new Date(value);
    if (!date || Number.isNaN(date.getTime())) return [label, JSON.stringify(toTree(value))];
    let text = date.toISOString().replace('.000Z', 'Z');
    const run = runStartedAt ? new Date(runStartedAt) : undefined;
    if (run && !Number.isNaN(run.getTime())) {
      const seconds = (date.getTime() - run.getTime()) / 1000;
      const abs = Math.abs(seconds);
      const amount = abs < 3600 ? `${Math.round(abs / 60)} min` : abs < 72 * 3600 ? `${(abs / 3600).toFixed(1)} h` : `${(abs / 86400).toFixed(1)} d`;
      text += seconds < 0 ? ` (${amount} before the run)` : ` (${amount} after the run)`;
    }
    return [label, text];
  }

  function jwtSummary(header, payload, ctx, summary) {
    if (isObject(header)) {
      for (const k of ['alg', 'typ', 'kid']) if (header[k] !== undefined) summary.push([k, String(header[k])]);
      if (Array.isArray(header.x5c)) summary.push(['x5c', `${header.x5c.length} certificate${header.x5c.length === 1 ? '' : 's'}`]);
    }
    if (isObject(payload)) {
      for (const k of ['iss', 'sub', 'vct', 'aud', 'client_id', 'response_type', 'nonce']) {
        if (payload[k] !== undefined) summary.push([k, typeof payload[k] === 'string' ? payload[k] : JSON.stringify(payload[k])]);
      }
      for (const k of ['iat', 'nbf', 'exp']) if (payload[k] !== undefined) summary.push(timeRow(k, payload[k], ctx.runStartedAt));
      if (payload.ttl !== undefined) summary.push(['ttl', `${payload.ttl} s`]);
      const ref = isObject(payload.status) && isObject(payload.status.status_list) ? payload.status.status_list : undefined;
      if (ref) summary.push(['status', `idx ${JSON.stringify(ref.idx) ?? '(none)'} in ${typeof ref.uri === 'string' ? ref.uri : ref.uri === undefined ? '(no uri)' : JSON.stringify(ref.uri)}`]);
    }
  }

  // ------------------------------------------------------------------------------------------------ mdoc

  /** The documents of a DeviceResponse, or the one IssuerSigned; undefined when the value is neither. */
  function mdocDocuments(value) {
    if (!(value instanceof CMap)) return undefined;
    const documents = get(value, 'documents');
    if (Array.isArray(documents)) {
      return {
        kind: 'DeviceResponse',
        documents: documents.map((d) => ({ docType: get(d, 'docType'), issuerSigned: get(d, 'issuerSigned'), deviceSigned: get(d, 'deviceSigned') })),
      };
    }
    if (get(value, 'issuerAuth') !== undefined || get(value, 'nameSpaces') !== undefined) {
      return { kind: 'IssuerSigned', documents: [{ issuerSigned: value }] };
    }
    return undefined;
  }

  /** The MSO of an IssuerSigned (issuerAuth payload, tag 24); `error` explains why there is none. */
  function readMso(issuerSigned) {
    try {
      const cose = readCose(get(issuerSigned, 'issuerAuth'));
      if (!(cose.payload instanceof Uint8Array)) return { cose, error: 'issuerAuth has no payload' };
      const payload = cborValue(cose.payload);
      if (!(payload instanceof CTag) || payload.tag !== 24 || !(payload.value instanceof Uint8Array)) {
        return { cose, mso: payload, error: 'the issuerAuth payload is not an embedded CBOR data item (tag 24)' };
      }
      return { cose, mso: cborValue(payload.value) };
    } catch (error) {
      return { error: message(error) };
    }
  }

  /** The status reference of an MSO: `{ statusList: {idx, uri}, identifierList: {id, uri} }`. */
  function msoStatus(mso) {
    const status = get(mso, 'status');
    const statusList = get(status, 'status_list');
    const identifierList = get(status, 'identifier_list');
    return {
      statusList: statusList instanceof CMap ? { idx: get(statusList, 'idx'), uri: get(statusList, 'uri') } : undefined,
      identifierList: identifierList instanceof CMap ? { id: get(identifierList, 'id'), uri: get(identifierList, 'uri') } : undefined,
    };
  }

  async function mdocView(value, ctx, view) {
    const found = mdocDocuments(value);
    const { summary, sections, warnings } = view;
    if (found.kind === 'DeviceResponse') {
      summary.push(['structure', 'DeviceResponse']);
      if (get(value, 'version') !== undefined) summary.push(['version', String(get(value, 'version'))]);
      if (get(value, 'status') !== undefined) summary.push(['status', String(toTree(get(value, 'status')))]);
      summary.push(['documents', String(found.documents.length)]);
      const errors = get(value, 'documentErrors');
      if (errors !== undefined) summary.push(['documentErrors', JSON.stringify(toTree(errors))]);
    } else summary.push(['structure', 'IssuerSigned']);

    for (let n = 0; n < found.documents.length; n++) {
      const doc = found.documents[n];
      const prefix = found.documents.length > 1 ? `document ${n + 1} ` : '';
      const { issuerSigned } = doc;
      if (!(issuerSigned instanceof CMap)) {
        warnings.push(`${prefix}has no issuerSigned map`);
        continue;
      }
      const read = readMso(issuerSigned);
      const mso = read.mso;
      if (read.error) warnings.push(`${prefix}MSO: ${read.error}`);
      const msoDocType = get(mso, 'docType');
      if (doc.docType !== undefined) summary.push([`${prefix}docType`, String(toTree(doc.docType))]);
      if (msoDocType !== undefined && msoDocType !== doc.docType) summary.push([`${prefix}${doc.docType === undefined ? 'docType' : 'MSO docType'}`, String(toTree(msoDocType))]);
      if (doc.docType !== undefined && msoDocType !== undefined && msoDocType !== doc.docType) warnings.push(`${prefix}docType ${doc.docType} differs from the MSO docType ${msoDocType}`);
      const digestAlgorithm = get(mso, 'digestAlgorithm');
      if (mso instanceof CMap) {
        if (get(mso, 'version') !== undefined) summary.push([`${prefix}MSO version`, String(toTree(get(mso, 'version')))]);
        if (digestAlgorithm !== undefined) summary.push([`${prefix}digestAlgorithm`, String(toTree(digestAlgorithm))]);
        const validity = get(mso, 'validityInfo');
        for (const k of ['signed', 'validFrom', 'validUntil', 'expectedUpdate']) {
          const v = get(validity, k);
          if (v !== undefined) summary.push(timeRow(`${prefix}${k}`, v, ctx.runStartedAt));
        }
        const status = msoStatus(mso);
        if (status.statusList) summary.push([`${prefix}status`, `status_list idx ${JSON.stringify(toTree(status.statusList.idx))} in ${status.statusList.uri === undefined ? '(no uri)' : String(toTree(status.statusList.uri))}`]);
        if (status.identifierList) summary.push([`${prefix}status`, `identifier_list id ${JSON.stringify(toTree(status.identifierList.id))} in ${status.identifierList.uri === undefined ? '(no uri)' : String(toTree(status.identifierList.uri))}`]);
      }
      if (read.cose) {
        const alg = get(read.cose.protectedHeader, 1);
        if (alg !== undefined) summary.push([`${prefix}issuerAuth alg`, COSE_ALGS[alg] ? `${COSE_ALGS[alg]} (${alg})` : String(toTree(alg))]);
        const chain = x5chainCount(read.cose.unprotected) || x5chainCount(read.cose.protectedHeader);
        summary.push([`${prefix}x5chain`, `${chain} certificate${chain === 1 ? '' : 's'}`]);
        if (read.cose.protectedError) warnings.push(`${prefix}issuerAuth protected header: ${read.cose.protectedError}`);
      }

      // The elements, each IssuerSignedItem digest recomputed over its tag-24 encoding.
      const valueDigests = get(mso, 'valueDigests');
      const hashName = typeof digestAlgorithm === 'string' ? digestAlgorithm.toLowerCase() : 'sha-256';
      const canHash = Boolean(globalThis.crypto && globalThis.crypto.subtle) && HASHES[hashName];
      if (!canHash && mso) warnings.push(`${prefix}digests not recomputed (${globalThis.crypto && globalThis.crypto.subtle ? `digestAlgorithm ${digestAlgorithm} unknown` : 'crypto.subtle not available'})`);
      const rows = [];
      let mismatches = 0;
      const nameSpaces = get(issuerSigned, 'nameSpaces');
      for (const [namespace, items] of nameSpaces instanceof CMap ? nameSpaces.entries : []) {
        for (const item of Array.isArray(items) ? items : []) {
          const row = { namespace: toTree(namespace), element: null, value: null, digestID: null, digest: null };
          let signedItem;
          if (item instanceof CTag && item.tag === 24 && item.value instanceof Uint8Array) {
            try {
              signedItem = cborValue(item.value);
            } catch (error) {
              row.value = { $type: 'error', message: message(error), offset: error.offset ?? 0 };
            }
          } else row.value = { $type: 'error', message: 'the IssuerSignedItem is not an embedded CBOR data item (tag 24)', offset: 0 };
          if (signedItem !== undefined) {
            row.element = toTree(get(signedItem, 'elementIdentifier'));
            row.value = toTree(get(signedItem, 'elementValue'));
            row.digestID = toTree(get(signedItem, 'digestID'));
          }
          if (canHash && item instanceof CTag && item.raw) {
            const expected = get(get(valueDigests, namespace), get(signedItem, 'digestID'));
            const computed = await digest(hashName, item.raw);
            if (!(expected instanceof Uint8Array)) row.digest = 'not in the MSO';
            else if (bytesToHex(expected) === bytesToHex(computed)) row.digest = 'match';
            else row.digest = 'MISMATCH';
            if (row.digest !== 'match') mismatches++;
          }
          rows.push(row);
        }
      }
      summary.push([`${prefix}elements`, `${rows.length}${canHash && mso ? `, ${mismatches ? `${mismatches} digest${mismatches === 1 ? '' : 's'} not matching the MSO` : 'all digests match the MSO'}` : ''}`]);
      if (mismatches) warnings.push(`${prefix}${mismatches} element digest${mismatches === 1 ? ' does' : 's do'} not match the MSO`);
      sections.push({ label: `${prefix}Elements`, value: rows, note: 'namespace / element / value; digest recomputed over the tag-24 IssuerSignedItemBytes' });
      if (mso !== undefined) sections.push({ label: `${prefix}MSO`, value: toTree(mso) });
      if (read.cose) {
        sections.push({ label: `${prefix}issuerAuth protected header`, value: labelled(read.cose.protectedHeader, COSE_LABELS) });
        sections.push({ label: `${prefix}issuerAuth unprotected header`, value: labelled(read.cose.unprotected, COSE_LABELS) });
      }
      if (doc.deviceSigned !== undefined) sections.push({ label: `${prefix}deviceSigned`, value: toTree(doc.deviceSigned) });
    }
  }

  // ------------------------------------------------------------------------------------------------ artifacts

  const lastSegment = (name) => String(name || '').split('/').pop();

  /** The file name without the `alongside-<n>.` and `<n>-` prefixes and with `.valid.` taken out. */
  function baseName(name) {
    return lastSegment(name)
      .replace(/^alongside-\d+\./, '')
      .replace(/^\d+-/, '')
      .replace(/\.valid\./, '.');
  }

  const alongsidePrefix = (name) => (lastSegment(name).match(/^alongside-\d+\./) || [''])[0];

  function stepFile(ctx, name) {
    const files = (ctx && ctx.stepFiles) || {};
    if (ArrayBuffer.isView(files[name])) return toBytes(files[name]);
    for (const [key, bytes] of Object.entries(files)) if (lastSegment(key) === name && ArrayBuffer.isView(bytes)) return toBytes(bytes);
    return undefined;
  }

  /** The status reference of the step's credential that belongs to the list `name`. */
  async function credentialReference(name, ctx) {
    const prefix = alongsidePrefix(name);
    const sdJwt = stepFile(ctx, `${prefix}credential.sd-jwt`) || stepFile(ctx, `${prefix}presentation.sd-jwt`);
    if (sdJwt) {
      const text = utf8(sdJwt);
      const jws = text === null ? undefined : readJws(text.split('~')[0]);
      const ref = jws && isObject(jws.payload) && isObject(jws.payload.status) ? jws.payload.status.status_list : undefined;
      if (isObject(ref)) return { from: `${prefix}credential.sd-jwt`, idx: ref.idx, uri: ref.uri };
    }
    for (const file of [`${prefix}credential.issuer-signed.cbor`, `${prefix}presentation.device-response.cbor`]) {
      const bytes = stepFile(ctx, file);
      if (!bytes) continue;
      try {
        const found = mdocDocuments(cborValue(bytes));
        const mso = found && found.documents[0] && readMso(found.documents[0].issuerSigned).mso;
        if (mso) return { from: file, ...msoStatus(mso) };
      } catch {
        /* not an mdoc */
      }
    }
    return undefined;
  }

  async function statusListView(name, bytes, kind, ctx, view) {
    const list = await statusList(kind === 'cwt' ? bytes : utf8(bytes) ?? '', kind);
    if (list.error) {
      view.warnings.push(`status list: ${list.error}`);
      return;
    }
    view.kind = 'status-list';
    view.summary.push(['bits', String(list.bits)], ['entries', String(list.length)]);
    view.summary.push(['statuses', Object.entries(list.histogram).map(([v, c]) => `${statusName(Number(v))}: ${c}`).join(', ')]);
    const ref = await credentialReference(name, ctx);
    const idx = ref && (ref.statusList ? ref.statusList.idx : ref.idx);
    if (ref && idx !== undefined) {
      const label = `value at idx ${JSON.stringify(toTree(idx))}`;
      if (!Number.isInteger(idx) || idx < 0) view.summary.push([label, `idx is not a non-negative integer (index from ${ref.from})`]);
      else {
        const value = list.valueAt(idx);
        view.summary.push([label, value === undefined ? `outside the ${list.length} entries` : `${statusName(value)} (index from ${ref.from})`]);
      }
    }
    const nonZero = list.nonZero(64);
    view.sections.push({
      label: 'Status list',
      value: { bits: list.bits, entries: list.length, decompressedBytes: list.bytes, histogram: list.histogram, nonZero: nonZero.map(([i, v]) => `${i}: ${statusName(v)}`) },
      note: nonZero.length === 64 ? 'first 64 entries with a non-zero status' : 'entries with a non-zero status',
    });
  }

  function cwtSummary(claims, ctx, summary) {
    if (!(claims instanceof CMap)) return;
    for (const label of [1, 2]) if (get(claims, label) !== undefined) summary.push([CWT_LABELS[label], String(toTree(get(claims, label)))]);
    for (const label of [6, 5, 4]) if (get(claims, label) !== undefined) summary.push(timeRow(CWT_LABELS[label], get(claims, label), ctx.runStartedAt));
    if (get(claims, 65534) !== undefined) summary.push(['ttl', `${toTree(get(claims, 65534))} s`]);
  }

  async function coseView(name, bytes, value, ctx, view) {
    const base = baseName(name);
    let cose;
    try {
      cose = readCose(value);
    } catch (error) {
      if (base.startsWith('status-list') || base.startsWith('identifier-list')) view.warnings.push(`${base.startsWith('status-list') ? 'status list' : 'identifier list'}: ${message(error)}`);
      return false;
    }
    view.summary.push(['structure', cose.tag === 17 ? 'COSE_Mac0' : cose.tag === 18 ? 'COSE_Sign1' : 'COSE structure (untagged)']);
    const alg = get(cose.protectedHeader, 1);
    if (alg !== undefined) view.summary.push(['alg', COSE_ALGS[alg] ? `${COSE_ALGS[alg]} (${alg})` : String(toTree(alg))]);
    const typ = get(cose.protectedHeader, 16);
    if (typ !== undefined) view.summary.push(['typ', String(toTree(typ))]);
    const chain = x5chainCount(cose.protectedHeader) || x5chainCount(cose.unprotected);
    view.summary.push(['x5chain', `${chain} certificate${chain === 1 ? '' : 's'}`]);
    if (cose.protectedError) view.warnings.push(`protected header: ${cose.protectedError}`);
    view.sections.push({ label: 'Protected header', value: cose.protectedError ? { $type: 'error', message: cose.protectedError, offset: 0 } : labelled(cose.protectedHeader, COSE_LABELS) });
    view.sections.push({ label: 'Unprotected header', value: labelled(cose.unprotected, COSE_LABELS) });
    if (cose.payload instanceof Uint8Array) {
      let claims;
      try {
        claims = cborValue(cose.payload);
      } catch (error) {
        view.warnings.push(`payload: ${message(error)}`);
        view.sections.push({ label: 'Payload', value: toTree(cose.payload) });
      }
      if (claims !== undefined) {
        cwtSummary(claims, ctx, view.summary);
        view.sections.push({ label: 'Claims', value: labelled(claims, CWT_LABELS) });
        const identifiers = get(get(claims, 65530), 'identifiers');
        if (identifiers instanceof CMap) view.summary.push(['identifiers', String(identifiers.entries.length)]);
        if (get(claims, 65533) !== undefined || base.startsWith('status-list')) await statusListView(name, bytes, 'cwt', ctx, view);
        if (identifiers instanceof CMap || base.startsWith('identifier-list')) {
          view.kind = 'cbor';
          const ref = await credentialReference(name, ctx);
          const id = ref && ref.identifierList ? ref.identifierList.id : undefined;
          if (id instanceof Uint8Array && identifiers instanceof CMap) {
            const listed = identifiers.entries.some(([k]) => k instanceof Uint8Array && bytesToHex(k) === bytesToHex(id));
            view.summary.push([`id ${bytesToHex(id)}`, `${listed ? 'listed (revoked)' : 'not listed'} (id from ${ref.from})`]);
          }
        }
      }
    } else view.summary.push(['payload', cose.payload === null ? 'detached (nil)' : 'not a byte string']);
    view.summary.push(['signature', cose.signature instanceof Uint8Array ? `${cose.signature.length} bytes` : 'not a byte string']);
    return true;
  }

  async function cborView(name, bytes, ctx, view) {
    view.kind = 'cbor';
    const tree = decodeCbor(bytes);
    let value;
    try {
      value = cborValue(bytes);
    } catch {
      value = undefined;
    }
    if (value !== undefined) {
      if (mdocDocuments(value)) {
        view.kind = 'mdoc';
        await mdocView(value, ctx, view);
      } else if (value instanceof CMap && get(value, 'lst') !== undefined) {
        await statusListView(name, bytes, 'cwt', ctx, view);
      } else await coseView(name, bytes, value, ctx, view);
    }
    view.sections.push({ label: tree && tree.$type === 'error' ? 'Error' : 'CBOR', value: tree });
    if (tree && tree.$type === 'error') view.warnings.push(tree.message);
  }

  async function jwsView(name, text, ctx, view) {
    view.kind = 'jwt';
    const jws = readJws(text);
    view.warnings.push(...(jws.warnings || []));
    if (jws.error && !jws.header) {
      view.warnings.push(jws.error);
      view.kind = 'text';
      view.sections.push({ label: 'Error', value: { $type: 'error', message: jws.error, offset: 0 } }, { label: 'Text', value: text });
      return;
    }
    if (jws.jwe) {
      view.summary.push(['structure', 'JWE (encrypted)']);
      for (const k of ['alg', 'enc', 'kid']) if (jws.header[k] !== undefined) view.summary.push([k, String(jws.header[k])]);
      view.sections.push({ label: 'JWE protected header', value: jsonTree(jws.header) });
      return;
    }
    jwtSummary(jws.header, jws.payload, ctx, view.summary);
    view.summary.push(['signature', jws.signatureLength ? `${jws.signatureLength} bytes` : 'none']);
    const shown = jwsTree(jws);
    view.sections.push({ label: 'Header', value: shown.header }, { label: 'Payload', value: shown.payload === undefined ? null : shown.payload });
    if (jws.error) view.warnings.push(jws.error);
    if (baseName(name).startsWith('status-list') || (!jws.binary && isObject(jws.payload) && isObject(jws.payload.status_list))) await statusListView(name, ascii(text), 'jwt', ctx, view);
  }

  async function sdJwtView(name, text, ctx, view) {
    view.kind = 'sd-jwt';
    const sd = await decodeSdJwt(text);
    if (!sd.issuerJwt || (sd.issuerJwt.error && !sd.issuerJwt.header)) {
      view.warnings.push(...(sd.warnings || []));
      view.sections.push({ label: 'Error', value: { $type: 'error', message: sd.error || 'not an SD-JWT', offset: 0 } }, { label: 'Text', value: text });
      return;
    }
    jwtSummary(sd.issuerJwt.header, sd.issuerJwt.payload, ctx, view.summary);
    const malformed = sd.disclosures.filter((d) => d.error).length;
    const unreferenced = sd.disclosures.filter((d) => !d.error && d.referencedAt === null && d.digest !== null).length;
    view.summary.push(['disclosures', `${sd.disclosures.length}${malformed ? `, ${malformed} malformed` : ''}${unreferenced ? `, ${unreferenced} not referenced` : ''}`]);
    view.summary.push(['KB-JWT', sd.kbJwt ? 'present' : 'none']);
    if (sd.sdHash) view.summary.push(['sd_hash', sd.sdHash.computed === null ? 'not computed' : sd.sdHash.match ? 'matches' : 'does NOT match']);
    if (sd.kbJwt && isObject(sd.kbJwt.payload)) {
      for (const k of ['aud', 'nonce']) if (sd.kbJwt.payload[k] !== undefined) view.summary.push([`KB-JWT ${k}`, String(sd.kbJwt.payload[k])]);
      if (sd.kbJwt.payload.iat !== undefined) view.summary.push(timeRow('KB-JWT iat', sd.kbJwt.payload.iat, ctx.runStartedAt));
    }
    view.warnings.push(...sd.warnings);
    view.sections.push({ label: 'Claims', value: sd.claims, note: 'payload with the disclosures put in place' });
    view.sections.push({
      label: 'Disclosures',
      value: sd.disclosures.map((d) => {
        const out = { name: d.name, value: d.value, salt: d.salt, digest: d.digest, referencedAt: d.referencedAt, duplicate: d.duplicate };
        if (d.error) out.error = d.error;
        return out;
      }),
    });
    view.sections.push({ label: 'Issuer JWT header', value: sd.issuerJwt.header }, { label: 'Issuer JWT payload', value: sd.issuerJwt.payload === undefined ? null : sd.issuerJwt.payload });
    if (sd.kbJwt) {
      if (sd.kbJwt.error) view.warnings.push(`KB-JWT: ${sd.kbJwt.error}`);
      else view.sections.push({ label: 'KB-JWT header', value: sd.kbJwt.header }, { label: 'KB-JWT payload', value: sd.kbJwt.payload === undefined ? null : sd.kbJwt.payload });
    }
  }

  function urlView(text, view) {
    view.kind = 'url';
    const trimmed = text.trim();
    let url;
    try {
      url = new URL(trimmed);
    } catch {
      view.kind = 'text';
      view.warnings.push('not a URL');
      view.sections.push({ label: 'Text', value: text });
      return undefined;
    }
    view.summary.push(['scheme', url.protocol.replace(/:$/, '')]);
    if (url.host) view.summary.push(['host', url.host]);
    if (url.pathname && url.pathname !== '/') view.summary.push(['path', decodeURIComponent(url.pathname)]);
    const entries = [...url.searchParams.entries()];
    const names = entries.map(([k]) => k);
    const duplicates = names.map((k, i) => (names.indexOf(k) !== i ? i : -1)).filter((i) => i >= 0);
    const params = duplicates.length || names.includes('$type') ? { $type: 'map', entries, duplicates } : Object.fromEntries(entries);
    view.sections.push({ label: 'Query parameters', value: params }, { label: 'URL', value: trimmed });
    return url;
  }

  const DATA_HEX_LIMIT = 4096;

  function hexView(bytes, view) {
    view.kind = 'hex';
    view.sections.push({
      label: bytes.length > DATA_HEX_LIMIT ? `Hex (first ${DATA_HEX_LIMIT} of ${bytes.length} bytes)` : `Hex (${bytes.length} bytes)`,
      value: bytesToHex(bytes, DATA_HEX_LIMIT),
    });
  }

  /** Decodes one artifact file by its name. Never rejects: an error becomes a section labelled 'Error' and a warning. */
  async function decodeArtifact(name, bytes, ctx) {
    const view = { kind: 'text', summary: [], sections: [], warnings: [] };
    ctx = ctx || {};
    try {
      if (!(bytes instanceof Uint8Array)) {
        if (typeof bytes === 'string') bytes = ascii(bytes);
        else if (bytes && (bytes instanceof ArrayBuffer || ArrayBuffer.isView(bytes))) bytes = toBytes(bytes);
        else {
          view.warnings.push('no content');
          view.sections.push({ label: 'Error', value: { $type: 'error', message: 'the file content is not available', offset: 0 } });
          return view;
        }
      }
      const base = baseName(name);
      const text = utf8(bytes);
      if (/\.(cbor|cwt)$/.test(base)) {
        await cborView(name, bytes, ctx, view);
      } else if (text === null) {
        view.warnings.push('not UTF-8 text');
        hexView(bytes, view);
      } else if (/\.jwt$/.test(base)) {
        await jwsView(name, text, ctx, view);
      } else if (/\.sd-jwt$/.test(base)) {
        await sdJwtView(name, text, ctx, view);
      } else if (/\.json$/.test(base)) {
        let json;
        try {
          json = parseJson(text, 'the JSON', view.warnings);
          view.kind = 'json';
        } catch (error) {
          view.warnings.push(`not JSON: ${message(error)}`);
          view.sections.push({ label: 'Text', value: text });
          return view;
        }
        if (base.startsWith('status-list') && isObject(json) && json.lst !== undefined) await statusListView(name, bytes, 'jwt', ctx, view);
        view.sections.push({ label: 'JSON', value: jsonTree(json) });
      } else if (base === 'invocation.txt') {
        const url = urlView(text, view);
        const request = url && url.searchParams.get('request');
        if (request && looksLikeJws(request)) {
          const jws = decodeJws(request);
          view.sections.push({ label: 'request (header)', value: jws.header }, { label: 'request (payload)', value: jws.payload === undefined ? null : jws.payload });
        }
      } else if (/^credential-\d+\.txt$/.test(base)) {
        const trimmed = text.trim();
        if (trimmed.includes('~')) await sdJwtView(name, trimmed, ctx, view);
        else if (trimmed.split('.').length === 3) await jwsView(name, trimmed, ctx, view);
        else {
          const raw = base64urlToBytes(trimmed);
          if (!raw) {
            view.warnings.push('neither an SD-JWT, a JWS nor base64url');
            view.sections.push({ label: 'Text', value: text });
          } else await cborView(name, raw, ctx, view);
        }
      } else {
        view.kind = 'text';
        view.sections.push({ label: 'Text', value: text });
      }
      return view;
    } catch (error) {
      view.warnings.push(message(error));
      view.sections.push({ label: 'Error', value: { $type: 'error', message: message(error), offset: error.offset ?? 0 } });
      return view;
    }
  }

  const api = {
    base64ToBytes,
    base64urlToBytes,
    bytesToHex,
    utf8,
    gunzip,
    inflate,
    decodeCbor,
    decodeJws,
    decodeSdJwt,
    statusList,
    looksLikeJws,
    looksLikeSdJwt,
    decodeArtifact,
    baseName,
  };
  return Object.freeze(api);
})();
