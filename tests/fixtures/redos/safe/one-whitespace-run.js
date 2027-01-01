export function headers(email) {
  return email.text.match(/^Subject:\s*\w+$/);
}
