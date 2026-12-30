// ruleid: leas-insecure-random-token
const resetToken = Math.random().toString(36).slice(2);
// ruleid: leas-insecure-random-token
const sessionId = Math.floor(Math.random() * 1e9);
// ruleid: leas-insecure-random-token
function generateToken() {
  return Math.random().toString(16).substring(2);
}
const user = {
  name: 'fixture',
  // ok: leas-insecure-random-token
  id: Math.random().toString(36),
};
// ok: leas-insecure-random-token
const delay = Math.random() * 1000;
// ok: leas-insecure-random-token
const width = Math.round(Math.random() * 100);

module.exports = { resetToken, sessionId, generateToken, user, delay, width };
