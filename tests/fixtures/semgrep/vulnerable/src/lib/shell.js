const cp = require('child_process');
const { execSync } = require('node:child_process');
const { exec: runShell } = require('child_process');

function run(userInput) {
  // ruleid: leas-node-command-injection-exec
  cp.exec(`ls ${userInput}`);
  // ruleid: leas-node-command-injection-exec
  execSync('git log ' + userInput);
  // ruleid: leas-node-command-injection-exec
  runShell(userInput, () => {});
  // ruleid: leas-node-command-injection-exec
  require('child_process').exec(userInput);
  // ok: leas-node-command-injection-exec
  execSync('git status');
  // ok: leas-node-command-injection-exec
  cp.execFile('git', ['log', userInput]);
}

module.exports = { run };
