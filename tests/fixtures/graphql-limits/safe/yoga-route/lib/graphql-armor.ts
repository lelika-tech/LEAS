import { maxAliasesPlugin } from '@escape.tech/graphql-armor-max-aliases';
import { maxDepthPlugin } from '@escape.tech/graphql-armor-max-depth';
import { costLimitPlugin } from '@escape.tech/graphql-armor-cost-limit';

export function limitPlugins(maxDepth: number) {
  return [
    maxDepthPlugin({ n: maxDepth }),
    maxAliasesPlugin({ n: 10 }),
    costLimitPlugin({ maxCost: 5000 }),
  ];
}
