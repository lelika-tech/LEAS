
const crypto = require('crypto');

const ALGORITHM = 'aes-256-gcm';

function loadKey() {
  const hex = process.env.TOKEN_ENCRYPTION_KEY;
  if (!hex) throw new Error('TOKEN_ENCRYPTION_KEY is required');
  return Buffer.from(hex, 'hex');
}

class DecryptionError extends Error {}

function decryptToken(payload) {
  try {
    const [ivB64, tagB64, dataB64] = payload.split('.');
    const decipher = crypto.createDecipheriv(ALGORITHM, loadKey(), Buffer.from(ivB64, 'base64'), {
      authTagLength: 16,
    });
    decipher.setAuthTag(Buffer.from(tagB64, 'base64'));
    return decipher.update(dataB64, 'base64', 'utf8') + decipher.final('utf8');
  } catch (err) {
    throw new DecryptionError('Unable to decrypt token', { cause: err });
  }
}

module.exports = { decryptToken, DecryptionError };
