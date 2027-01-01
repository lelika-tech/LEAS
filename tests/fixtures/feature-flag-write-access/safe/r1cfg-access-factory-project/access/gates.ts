import type { Access } from 'payload';

export const envOpens =
  (flag: string): Access =>
  ({ req }) => {
    const isAdmin = Boolean(req.user?.roles?.includes('admin'));
    if (process.env[flag] === '1' && isAdmin) return true;
    return false;
  };

export const signedIn: Access = ({ req }) => Boolean(req.user);
