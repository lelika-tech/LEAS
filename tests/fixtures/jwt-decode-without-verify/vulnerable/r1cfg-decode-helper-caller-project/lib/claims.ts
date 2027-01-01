import { jwtDecode } from 'jwt-decode';

export function peekClaims(token: string) {
  return jwtDecode<{ sub: string; role?: string; name?: string }>(token);
}
