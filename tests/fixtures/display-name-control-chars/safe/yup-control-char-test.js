const yup = require('yup');

const CONTROL_OR_FORMAT = /[\p{Cc}\p{Cf}\p{Co}\p{Cn}]/u;

const signupSchema = yup.object({
  email: yup.string().email().required(),
  username: yup
    .string()
    .required()
    .min(3)
    .max(24)
    .matches(/^[^<>]+$/, 'Username contains invalid characters')
    .test('no-control', 'Username contains invalid characters', (v) => !v || !CONTROL_OR_FORMAT.test(v)),
});

module.exports = { signupSchema };
