import { levelOf } from './roles';

export function authorize(userRole: string | undefined, minimumRole: string): void {
  if (levelOf(userRole) < levelOf(minimumRole)) {
    throw new Error('forbidden');
  }
}
