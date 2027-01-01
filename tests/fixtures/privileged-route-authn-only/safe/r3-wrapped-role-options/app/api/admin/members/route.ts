import { NextResponse } from 'next/server'
import { store } from '@/lib/store'
import { secureWrapper } from '@/lib/api/secure-wrapper'

export const POST = secureWrapper(
  async (data, _req, actor) => {
    const member = await store.member.update({
      where: { id: String(data.memberId) },
      data: { suspended: Boolean(data.suspended), changedBy: actor?.id },
    })
    return NextResponse.json({ id: member.id, suspended: member.suspended })
  },
  { requireAuth: true, allowedRoles: ['owner', 'admin'], maxBodyBytes: 4096 },
)
