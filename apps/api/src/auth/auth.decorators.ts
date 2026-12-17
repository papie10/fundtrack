import { SetMetadata } from '@nestjs/common';

export const IS_PUBLIC_KEY = 'isPublic';
export const ROLES_KEY = 'roles';
export const ALLOW_PASSWORD_CHANGE_KEY = 'allowPasswordChange';

// Every route needs a login unless it is marked @Public().
export const Public = () => SetMetadata(IS_PUBLIC_KEY, true);

// Restricts a route to users holding at least one of these roles.
export const Roles = (...roles: string[]) => SetMetadata(ROLES_KEY, roles);

// Routes marked with this can be used even while the user still has to
// change a temporary password. Everything else is blocked until they do.
export const AllowPasswordChange = () =>
  SetMetadata(ALLOW_PASSWORD_CHANGE_KEY, true);