const DISALLOWED = /[\p{Cc}\p{Cf}\u2028\u2029]/u;

export function validateDisplayName(name) {
  if (typeof name !== 'string') return 'Display name is required';
  const trimmed = name.trim();
  if (DISALLOWED.test(trimmed)) return 'Display name contains unsupported characters';
  if (trimmed.length < 2) return 'Display name is too short';
  if (trimmed.length > 40) return 'Display name is too long';
  return null;
}

export function sanitizeDisplayName(name) {
  return name.trim().replace(/\s+/g, ' ');
}
