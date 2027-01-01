import * as v from 'valibot';

export const NicknameSchema = v.pipe(v.string(), v.trim(), v.minLength(2), v.maxLength(30));

export const MemberSignup = v.object({
  nickname: NicknameSchema,
  email: v.pipe(v.string(), v.email()),
});
