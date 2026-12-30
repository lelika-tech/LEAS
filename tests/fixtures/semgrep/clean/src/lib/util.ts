import { randomBytes, randomUUID } from 'node:crypto';
import { execFile } from 'node:child_process';

export const sessionId = randomUUID();
export const resetToken = randomBytes(32).toString('hex');
export const jitter = Math.random() * 250;

export function listFiles(dir: string, done: (out: string) => void): void {
  execFile('ls', ['-la', dir], (_error, stdout) => done(stdout));
}

export function render(element: HTMLElement, text: string): void {
  element.textContent = text;
  element.innerHTML = '<span class="spinner"></span>';
}

export function parse(input: string): unknown {
  return JSON.parse(input);
}
