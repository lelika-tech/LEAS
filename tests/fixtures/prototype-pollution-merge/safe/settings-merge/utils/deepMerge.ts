type Plain = Record<string, unknown>;

const BLOCKED = new Set(['__proto__', 'constructor', 'prototype']);
const isObject = (v: unknown): v is Plain => typeof v === 'object' && v !== null && !Array.isArray(v);

export function deepMerge(target: Plain, source: Plain): Plain {
  for (const key of Object.keys(source)) {
    if (BLOCKED.has(key)) continue;
    const value = source[key];
    if (isObject(value)) {
      if (!isObject(target[key])) target[key] = {};
      deepMerge(target[key] as Plain, value);
    } else {
      target[key] = value;
    }
  }
  return target;
}
