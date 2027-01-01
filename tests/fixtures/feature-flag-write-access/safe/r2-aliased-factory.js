const whenEnvOpen = (envKey) => (args) => {
  if (process.env[envKey] === 'yes' && args.req.user && args.req.user.roles.includes('owner')) return true
  return false
}

const mutate = whenEnvOpen('BULK_SEED_OPEN')

module.exports = {
  slug: 'price-lists',
  access: { read: () => true, update: mutate, delete: mutate },
  fields: [{ name: 'label', type: 'text' }],
}