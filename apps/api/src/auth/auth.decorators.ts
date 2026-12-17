import { SetMetadata } from '@nestjs/common';

export const IS_PUBLIC_KEY = 'isPublic';
export const ROLES_KEY = 'roles';

// Every route needs a login unless it is marked @Public().
export const Public = () => SetMetadata(IS_PUBLIC_KEY, true);

// Restricts a route to users holding at least one of these roles.
export const Roles = (...roles: string[]) => SetMetadata(ROLES_KEY, roles);