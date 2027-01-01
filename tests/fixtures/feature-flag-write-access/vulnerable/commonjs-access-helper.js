const isImportRun = () => process.env.DATA_IMPORT === 'true';
const isAdmin = (user) => Boolean(user && user.roles && user.roles.includes('admin'));

const canWrite = ({ req }) => (isImportRun() ? true : isAdmin(req.user));

module.exports = {
  slug: 'locations',
  access: {
    read: () => true,
    create: canWrite,
    update: canWrite,
    delete: canWrite,
  },
  fields: [
    { name: 'name', type: 'text', required: true },
    { name: 'address', type: 'text' },
  ],
};
