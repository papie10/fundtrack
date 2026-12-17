import type { Request } from 'express';

export interface AuthUser {
  id: string;
  email: string;
  roles: string[];
  mustChangePassword: boolean;
}

export type AuthedRequest = Request & { user: AuthUser };

// Only roles that have started and have not ended count.
export function activeRoleNames(
  userRoles: { startsAt: Date; endsAt: Date | null; role: { name: string } }[],
  now: Date = new Date(),
): string[] {
  return userRoles
    .filter((ur) => ur.startsAt <= now && (ur.endsAt === null || ur.endsAt > now))
    .map((ur) => ur.role.name);
}