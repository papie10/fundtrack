import {
  BadRequestException,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import * as argon2 from 'argon2';
import { AuditService } from '../audit/audit.service';
import { PrismaService } from '../prisma/prisma.service';
import { activeRoleNames, AuthUser } from './auth.types';

const MAX_FAILED_LOGINS = 5;
const LOCK_MINUTES = 15;
const GENERIC_ERROR =
  'Invalid email or password, or the account is temporarily locked.';

@Injectable()
export class AuthService {
  // Used so a wrong email takes about as long as a wrong password.
  private readonly dummyHash = argon2.hash('not-a-real-password', {
    type: argon2.argon2id,
  });

  constructor(
    private readonly prisma: PrismaService,
    private readonly jwt: JwtService,
    private readonly audit: AuditService,
  ) {}

  async login(email: string, password: string, ip?: string) {
    const user = await this.prisma.user.findFirst({
      where: { email: { equals: email, mode: 'insensitive' } },
      include: { roles: { include: { role: true } } },
    });

    const now = new Date();
    const locked = user?.lockedUntil != null && user.lockedUntil > now;

    if (!user || user.status !== 'ACTIVE' || locked) {
      await argon2.verify(await this.dummyHash, password);
      await this.audit.record({
        action: 'AUTH_LOGIN_FAILED',
        actorId: user?.id ?? null,
        actorEmail: email,
        entityType: 'user',
        entityId: user?.id,
        metadata: {
          reason: !user ? 'unknown_email' : locked ? 'locked' : 'inactive',
        },
        ipAddress: ip,
      });
      throw new UnauthorizedException(GENERIC_ERROR);
    }

    const ok = await argon2.verify(user.passwordHash, password);
    if (!ok) {
      const failed = user.failedLoginCount + 1;
      const lock = failed >= MAX_FAILED_LOGINS;
      await this.prisma.user.update({
        where: { id: user.id },
        data: {
          failedLoginCount: lock ? 0 : failed,
          lockedUntil: lock
            ? new Date(now.getTime() + LOCK_MINUTES * 60_000)
            : null,
        },
      });
      await this.audit.record({
        action: 'AUTH_LOGIN_FAILED',
        actorId: user.id,
        actorEmail: user.email,
        entityType: 'user',
        entityId: user.id,
        metadata: { reason: 'wrong_password', failedAttempts: failed },
        ipAddress: ip,
      });
      if (lock) {
        await this.audit.record({
          action: 'AUTH_ACCOUNT_LOCKED',
          actorId: user.id,
          actorEmail: user.email,
          entityType: 'user',
          entityId: user.id,
          metadata: { lockMinutes: LOCK_MINUTES },
          ipAddress: ip,
        });
      }
      throw new UnauthorizedException(GENERIC_ERROR);
    }

    await this.prisma.user.update({
      where: { id: user.id },
      data: { failedLoginCount: 0, lockedUntil: null, lastLoginAt: now },
    });

    await this.audit.record({
      action: 'AUTH_LOGIN_SUCCESS',
      actorId: user.id,
      actorEmail: user.email,
      entityType: 'user',
      entityId: user.id,
      ipAddress: ip,
    });

    const accessToken = await this.jwt.signAsync({ sub: user.id });
    const authUser: AuthUser = {
      id: user.id,
      email: user.email,
      roles: activeRoleNames(user.roles, now),
      mustChangePassword: user.mustChangePassword,
    };
    return { accessToken, user: authUser };
  }

  async changePassword(
    userId: string,
    currentPassword: string,
    newPassword: string,
    ip?: string,
  ) {
    const user = await this.prisma.user.findUnique({ where: { id: userId } });
    if (!user) throw new UnauthorizedException();

    const currentOk = await argon2.verify(user.passwordHash, currentPassword);
    if (!currentOk) {
      await this.audit.record({
        action: 'AUTH_PASSWORD_CHANGE_FAILED',
        actorId: user.id,
        actorEmail: user.email,
        entityType: 'user',
        entityId: user.id,
        metadata: { reason: 'wrong_current_password' },
        ipAddress: ip,
      });
      throw new BadRequestException('The current password is incorrect.');
    }

    const same = await argon2.verify(user.passwordHash, newPassword);
    if (same) {
      throw new BadRequestException(
        'The new password must be different from the current one.',
      );
    }

    const passwordHash = await argon2.hash(newPassword, {
      type: argon2.argon2id,
    });
    await this.prisma.user.update({
      where: { id: userId },
      data: { passwordHash, mustChangePassword: false },
    });

    await this.audit.record({
      action: 'AUTH_PASSWORD_CHANGED',
      actorId: user.id,
      actorEmail: user.email,
      entityType: 'user',
      entityId: user.id,
      previousState: { mustChangePassword: user.mustChangePassword },
      newState: { mustChangePassword: false },
      ipAddress: ip,
    });
  }
}