const crypto = require('crypto');
const { sendSms } = require('./sms');
const db = require('./db');

function generateOtp() {
  return String(crypto.randomInt(100000, 1000000));
}

async function startPhoneLogin(userId, phone) {
  const code = generateOtp();
  const codeHash = await db.hashCode(code);
  await db.otpCodes.insert({ userId, codeHash, expiresAt: Date.now() + 5 * 60 * 1000 });
  await sendSms(phone, `Your login code is ${code}`);
}

module.exports = { startPhoneLogin };
