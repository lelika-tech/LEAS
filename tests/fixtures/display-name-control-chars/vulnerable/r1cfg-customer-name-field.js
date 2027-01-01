const yup = require('yup');

const customerSchema = yup.object({
  name: yup.string().required().max(80),
  email: yup.string().email().required(),
});

module.exports = { customerSchema };
