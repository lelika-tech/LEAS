export const databaseTls = () =>
  process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : undefined;
