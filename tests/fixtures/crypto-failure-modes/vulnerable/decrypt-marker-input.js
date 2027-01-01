const { createDecipheriv } = require('crypto');

function key() {
  return Buffer.from(process.env.NOTES_KEY, 'base64');
}

function decryptNote(blob) {
  try {
    const buf = Buffer.from(blob, 'base64');
    const decipher = createDecipheriv('aes-256-gcm', key(), buf.subarray(0, 12), { authTagLength: 16 });
    decipher.setAuthTag(buf.subarray(12, 28));
    return Buffer.concat([decipher.update(buf.subarray(28)), decipher.final()]).toString('utf8');
  } catch (e) {
    return '[unreadable] ' + blob;
  }
}

module.exports = { decryptNote };
