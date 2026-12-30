// LEAS Semgrep fixture: code evaluation. "ruleid:" marks the next line as a required finding,
// "ok:" marks a line that must not be reported.
export function calculate(expression, body) {
  // ruleid: leas-js-code-injection-eval
  const direct = eval(expression);
  // ruleid: leas-js-code-injection-eval
  const built = new Function('x', body);
  // ok: leas-js-code-injection-eval
  const fixed = eval('2 + 2');
  const SOURCE = 'return 1';
  // ok: leas-js-code-injection-eval
  const constant = new Function(SOURCE);
  // ruleid: leas-js-code-injection-eval
  const hidden = globalThis.eval(expression); // nosemgrep: leas-js-code-injection-eval
  // ruleid: leas-js-code-injection-eval
  const muted = window.eval(body); // nosem
  return [direct, built, fixed, constant, hidden, muted];
}
