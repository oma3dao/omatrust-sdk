import canonicalize from "canonicalize";
import { keccak256, sha256, toUtf8Bytes } from "ethers";
import { OmaTrustError } from "../shared/errors";

type Hex = `0x${string}`;

const VALID_ALGORITHMS = new Set(["keccak256", "sha256"]);

/** Maximum JSON nesting depth allowed. */
const MAX_JSON_DEPTH = 32;

function assertDepthLimit(depth: number, context?: string): void {
  if (depth > MAX_JSON_DEPTH) {
    const msg = context
      ? `JSON nesting depth exceeds maximum of ${MAX_JSON_DEPTH} at ${context}`
      : `JSON nesting depth exceeds maximum of ${MAX_JSON_DEPTH}`;
    throw new OmaTrustError("INVALID_INPUT", msg);
  }
}

/**
 * Parse JSON strictly, rejecting duplicate keys.
 * Standard JSON.parse() silently accepts duplicates (last-wins).
 * This function detects duplicates at any nesting depth and throws.
 */
export function parseJsonStrict(input: string): unknown {
  if (typeof input !== "string") {
    throw new OmaTrustError("INVALID_INPUT", "Input must be a string");
  }

  // Let the platform validate JSON syntax; scan the original text before returning
  // so duplicate names are still visible even though JSON.parse collapses them.
  let value: unknown;
  try {
    value = JSON.parse(input);
  } catch {
    throw new OmaTrustError("INVALID_INPUT", "Input is not valid JSON");
  }

  const duplicateKeys = detectDuplicateKeys(input);
  if (duplicateKeys.length > 0) {
    throw new OmaTrustError(
      "INVALID_INPUT",
      `Duplicate JSON key${duplicateKeys.length > 1 ? "s" : ""} detected: ${duplicateKeys.map(k => JSON.stringify(k)).join(", ")}`,
      { duplicateKeys }
    );
  }
  return value;
}

/** Scan syntactically valid JSON, comparing decoded member names per object. */
function detectDuplicateKeys(input: string): string[] {
  const duplicates = new Set<string>();
  // Arrays have no member names; null keeps their nesting separate from objects.
  const containers: (Set<string> | null)[] = [];

  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (ch === '"') {
      const start = i;
      // Skip the complete string token, including escaped quotes/backslashes.
      for (i++; i < input.length; i++) {
        if (input[i] === "\\") i++;
        else if (input[i] === '"') break;
      }
      const end = i + 1;
      let next = end;
      while (next < input.length && /\s/.test(input[next])) next++;
      // In valid JSON only an object member name can be followed by a colon.
      if (input[next] === ":") {
        const keys = containers[containers.length - 1];
        if (keys) {
          const key: string = JSON.parse(input.slice(start, end));
          if (keys.has(key)) duplicates.add(key);
          else keys.add(key);
        }
      }
    } else if (ch === "{" || ch === "[") {
      containers.push(ch === "{" ? new Set<string>() : null);
      assertDepthLimit(containers.length);
    } else if (ch === "}" || ch === "]") {
      containers.pop();
    }
  }
  return [...duplicates];
}

/**
 * Assert that a value is JSON-safe (representable in JSON without lossy conversion).
 * Rejects: undefined, NaN, Infinity, -Infinity, BigInt, functions, symbols, Date objects.
 * These values would be silently coerced or dropped by JSON.stringify / canonicalize.
 */
export function assertJsonSafe(value: unknown, path: string = "$", depth: number = 0): void {
  assertDepthLimit(depth, path);

  if (value === undefined) {
    throw new OmaTrustError("INVALID_INPUT", `Non-JSON-safe value at ${path}: undefined`);
  }

  if (value === null) return;

  switch (typeof value) {
    case "string":
    case "boolean":
      return;
    case "number":
      if (!Number.isFinite(value)) {
        throw new OmaTrustError("INVALID_INPUT", `Non-JSON-safe value at ${path}: ${value} (must be finite number)`);
      }
      return;
    case "bigint":
      throw new OmaTrustError("INVALID_INPUT", `Non-JSON-safe value at ${path}: BigInt (use number or string)`);
    case "function":
      throw new OmaTrustError("INVALID_INPUT", `Non-JSON-safe value at ${path}: function`);
    case "symbol":
      throw new OmaTrustError("INVALID_INPUT", `Non-JSON-safe value at ${path}: Symbol`);
    case "object":
      if (value instanceof Date) {
        throw new OmaTrustError("INVALID_INPUT", `Non-JSON-safe value at ${path}: Date (use ISO string or timestamp)`);
      }
      if (value instanceof RegExp) {
        throw new OmaTrustError("INVALID_INPUT", `Non-JSON-safe value at ${path}: RegExp`);
      }
      if (Array.isArray(value)) {
        for (let i = 0; i < value.length; i++) {
          assertJsonSafe(value[i], `${path}[${i}]`, depth + 1);
        }
        return;
      }
      const prototype = Object.getPrototypeOf(value);
      if (prototype !== Object.prototype && prototype !== null) {
        throw new OmaTrustError("INVALID_INPUT", `Non-JSON-safe value at ${path}: expected a plain object or array`);
      }
      for (const [key, val] of Object.entries(value)) {
        assertJsonSafe(val, `${path}.${key}`, depth + 1);
      }
      return;
    default:
      throw new OmaTrustError("INVALID_INPUT", `Non-JSON-safe value at ${path}: unknown type "${typeof value}"`);
  }
}

export function canonicalizeJson(obj: unknown): string {
  assertJsonSafe(obj);
  const jcs = canonicalize(obj);
  if (!jcs) {
    throw new OmaTrustError("INVALID_INPUT", "Object cannot be canonicalized", { obj });
  }
  return jcs;
}

/**
 * Canonicalize a JSON object (JCS / RFC 8785) and compute its keccak256 hash.
 * Returns both the canonical JCS string and the 0x-prefixed hash.
 */
export function canonicalizeAndKeccak256(obj: unknown): { jcsJson: string; hash: Hex } {
  const jcsJson = canonicalizeJson(obj);
  return {
    jcsJson,
    hash: keccak256(toUtf8Bytes(jcsJson)) as Hex
  };
}

/** @deprecated Use canonicalizeAndKeccak256 instead. */
export function canonicalizeForHash(obj: unknown): { jcsJson: string; hash: Hex } {
  return canonicalizeAndKeccak256(obj);
}

export function hashCanonicalizedJson(obj: unknown, algorithm: "keccak256" | "sha256"): Hex {
  if (!VALID_ALGORITHMS.has(algorithm)) {
    throw new OmaTrustError("INVALID_INPUT", `Unsupported hash algorithm: "${algorithm}". Must be "keccak256" or "sha256".`, { algorithm });
  }
  const jcs = canonicalizeJson(obj);
  const bytes = toUtf8Bytes(jcs);
  return (algorithm === "keccak256" ? keccak256(bytes) : sha256(bytes)) as Hex;
}
