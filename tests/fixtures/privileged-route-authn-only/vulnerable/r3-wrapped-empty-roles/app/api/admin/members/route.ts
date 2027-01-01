import { NextResponse } from 'next/server'
import { store } from '@/lib/store'
import { secureWrapper } from '@/lib/api/secure-wrapper'

export const DELETE = secureWrapper(async function removeMember(data, _req, actor) {
  await store.member.delete({ where: { id: String(data.memberId) } })
  return NextResponse.json({ removedBy: actor?.id })
}, { requireAuth: true, allowedRoles: [] })
