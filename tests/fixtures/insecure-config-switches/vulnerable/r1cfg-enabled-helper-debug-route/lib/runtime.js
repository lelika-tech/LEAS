export function enabled(name) {
  return !!process.env[name];
}
