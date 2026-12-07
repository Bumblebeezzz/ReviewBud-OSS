import { constants, closeSync, fstatSync, openSync, readSync } from "node:fs";
import { createHash } from "node:crypto";

export const MAX_BYTES = 64 * 1024;
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export function sha256(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

export function isDigest(value) {
  return typeof value === "string" && value.length === 64 && /^[a-f0-9]+$/.test(value);
}

export function encode(value) {
  return Buffer.from(JSON.stringify(value));
}

export function decode(bytes) {
  if (bytes.length > MAX_BYTES) throw new Error("Input exceeds 64 KiB");
  // Round-trip validation rejects duplicate keys, noncanonical numbers and BOMs.
  const body = bytes.at(-1) === 10 ? bytes.subarray(0, -1) : bytes;
  const value = JSON.parse(decoder.decode(body));
  if (!encode(value).equals(body)) throw new Error("Expected compact JSON without duplicate keys");
  return value;
}

export function hasKeys(value, keys) {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
}

export function readBounded(path) {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size > MAX_BYTES) throw new Error("Expected a regular file up to 64 KiB");
    const buffer = Buffer.alloc(MAX_BYTES + 1);
    let length = 0;
    while (length < buffer.length) {
      const count = readSync(fd, buffer, length, buffer.length - length, null);
      if (count === 0) break;
      length += count;
    }
    if (length > MAX_BYTES) throw new Error("Input exceeds 64 KiB");
    return buffer.subarray(0, length);
  } finally {
    closeSync(fd);
  }
}
