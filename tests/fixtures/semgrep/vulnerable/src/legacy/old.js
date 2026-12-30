// Listed in .semgrepignore; LEAS must still scan it.
module.exports = function legacy(input) {
  // ruleid: leas-js-code-injection-eval
  return eval(input);
};
