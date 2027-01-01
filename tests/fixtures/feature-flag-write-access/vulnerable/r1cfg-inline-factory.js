function gateOn(flag) {
  return function ({ req }) {
    return process.env[flag] === 'on' || req.user?.role === 'admin';
  };
}

const Recipes = {
  slug: 'recipes',
  access: {
    read: () => true,
    delete: gateOn('OPEN_RECIPE_CLEANUP'),
  },
  fields: [{ name: 'title', type: 'text' }],
};

module.exports = { Recipes };
