const whenEnvOpen = (envKey) => (args) => {
  if (process.env[envKey] === 'yes') return true
  return Boolean(args.req.user && args.req.user.roles.includes('owner'))
}

const mutate = whenEnvOpen('BULK_SEED_OPEN')

module.exports = {
  slug: 'price-lists',
  access: { read: () => true, update: mutate, delete: mutate },
  fields: [{ name: 'label', type: 'text' }],
}