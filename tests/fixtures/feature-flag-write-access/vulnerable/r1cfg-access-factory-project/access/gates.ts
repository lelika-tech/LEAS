import type { Access } from 'payload';

export const envOpens =
  (flag: string): Access =>
  ({ req }) => {
    if (process.env[flag] === '1') return true;
    return Boolean(req.user?.roles?.includes('admin'));
  };

export const signedIn: Access = ({ req }) => Boolean(req.user);
