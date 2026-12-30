import { exec as run, execSync, spawn } from 'node:child_process';
import * as childProcess from 'child_process';

export function deploy(branch: string): void {
  // ruleid: leas-node-command-injection-exec
  run(`git checkout ${branch}`);
  // ruleid: leas-node-command-injection-exec
  execSync(branch);
  // ruleid: leas-node-command-injection-exec
  childProcess.execSync('git pull origin ' + branch);
  // ok: leas-node-command-injection-exec
  execSync('npm ci');
  // ok: leas-node-command-injection-exec
  spawn('git', ['fetch', branch]);
}
