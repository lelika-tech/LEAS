const yup = require('yup');

const signupSchema = yup.object({
  email: yup.string().email().required(),
  username: yup
    .string()
    .required()
    .min(3)
    .max(24)
    .matches(/^[^<>]+$/, 'Username contains invalid characters'),
});

module.exports = { signupSchema };
