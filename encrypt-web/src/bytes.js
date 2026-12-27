export function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

/** Big-endian number in the given number of octets. */
export function number(value, octets) {
  const out = new Uint8Array(octets);
  for (let i = octets - 1; i >= 0; i--) {
    out[i] = value % 256;
    value = Math.floor(value / 256);
  }
  return out;
}

export const text = (s) => new TextEncoder().encode(s);

export function random(n) {
  return crypto.getRandomValues(new Uint8Array(n));
}

/** Reads untrusted data. Every read past the end is an error. */
export class Reader {
  constructor(data) {
    this.data = data;
    this.at = 0;
  }

  get left() {
    return this.data.length - this.at;
  }

  bytes(n) {
    if (n > this.left) throw new Error('The public key is cut off');
    return this.data.subarray(this.at, (this.at += n));
  }

  number(octets) {
    return this.bytes(octets).reduce((value, b) => value * 256 + b, 0);
  }

  /** Multiprecision integer, left-padded to a fixed size. */
  mpi(size) {
    const value = this.bytes(Math.ceil(this.number(2) / 8));
    if (value.length > size) throw new Error('The public key contains a wrong number');
    return concat(new Uint8Array(size - value.length), value);
  }

  end() {
    if (this.left) throw new Error('The public key contains unexpected data');
  }
}
