const roles = new Map([
  ['owner', { inherits: ['manager'], grants: ['org:delete'] }],
  ['manager', { inherits: ['member'], grants: ['team:invite'] }],
  ['member', { inherits: ['guest'], grants: ['doc:edit'] }],
  ['guest', { inherits: ['owner'], grants: ['doc:read'] }],
]);

function expand(role, acc = new Set()) {
  if (acc.has(role) || !roles.has(role)) return acc;
  acc.add(role);
  roles.get(role).inherits.forEach((r) => expand(r, acc));
  return acc;
}

module.exports = {
  can(role, grant) {
    return [...expand(role)].some((r) => roles.get(r).grants.includes(grant));
  },
};
