const isImportWindowOpen = () => process.env.DATA_IMPORT === 'true';
const isAdmin = (user) => Boolean(user && user.roles && user.roles.includes('admin'));

const canWrite = ({ req }) => isAdmin(req.user) && isImportWindowOpen();

module.exports = {
  slug: 'locations',
  access: {
    read: () => true,
    create: canWrite,
    update: ({ req }) => isAdmin(req.user),
    delete: ({ req }) => isAdmin(req.user),
  },
  fields: [
    { name: 'name', type: 'text', required: true },
    { name: 'address', type: 'text' },
  ],
};
