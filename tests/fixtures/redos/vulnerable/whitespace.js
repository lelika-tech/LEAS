export function section(email) {
  const label = email.body;
  return label.match(/\s*:\s*=\s*END/);
}
