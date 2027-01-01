export function validateDisplayName(name) {
  if (typeof name !== 'string') return 'Display name is required';
  const trimmed = name.trim();
  if (trimmed.length < 2) return 'Display name is too short';
  if (trimmed.length > 40) return 'Display name is too long';
  return null;
}

export function sanitizeDisplayName(name) {
  return name.trim().replace(/\s+/g, ' ');
}
