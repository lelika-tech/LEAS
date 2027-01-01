
function stripScripts(input) {
  return String(input).replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, '');
}

module.exports = { stripScripts };
