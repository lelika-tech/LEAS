import { jwtDecode } from 'jwt-decode';

// Non-security use only: shows the signed-in name and expiry in the UI. Access control
// is enforced by the API, which verifies every token.
export function peekClaims(token: string) {
  return jwtDecode<{ sub: string; name?: string; exp?: number }>(token);
}
