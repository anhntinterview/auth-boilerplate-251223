import { PostgresService } from '@/database/postgres.service';
import {
  BadRequestException,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import * as argon2 from 'argon2';
import { randomUUID } from 'crypto';
import { ChangePasswordDto, ForgotPasswordDto, ResetPasswordDto } from '../dto';

@Injectable()
export class PasswordService {
  constructor(private readonly postgres: PostgresService) {}

  async hash(password: string): Promise<string> {
    return argon2.hash(password, {
      type: argon2.argon2id,
      memoryCost: 65536,
      timeCost: 3,
      parallelism: 4,
    });
  }

  async verify(password: string, hash: string): Promise<boolean> {
    try {
      return await argon2.verify(hash, password);
    } catch {
      return false;
    }
  }

  validatePasswordStrength(password: string): {
    isValid: boolean;
    errors: string[];
  } {
    const errors: string[] = [];

    if (password.length < 8) {
      errors.push('Password must be at least 8 characters long');
    }

    if (!/[A-Z]/.test(password)) {
      errors.push('Password must contain at least one uppercase letter');
    }

    if (!/[a-z]/.test(password)) {
      errors.push('Password must contain at least one lowercase letter');
    }

    if (!/[0-9]/.test(password)) {
      errors.push('Password must contain at least one number');
    }

    if (!/[!@#$%^&*(),.?":{}|<>]/.test(password)) {
      errors.push('Password must contain at least one special character');
    }

    return {
      isValid: errors.length === 0,
      errors,
    };
  }

  async changePassword(dto: ChangePasswordDto) {
    const account = await this.postgres.account.findUnique({
      where: { id: dto.accountId },
    });

    if (!account || !account.passwordHash) {
      throw new UnauthorizedException('Account not found');
    }

    const valid = await this.verify(dto.currentPassword, account.passwordHash);
    if (!valid) {
      throw new UnauthorizedException('Current password is incorrect');
    }

    const strength = this.validatePasswordStrength(dto.newPassword);
    if (!strength.isValid) {
      throw new BadRequestException(strength.errors);
    }

    const newHash = await this.hash(dto.newPassword);

    await this.postgres.$transaction([
      this.postgres.account.update({
        where: { id: dto.accountId },
        data: { passwordHash: newHash },
      }),
      this.postgres.session.deleteMany({
        where: { id: dto.accountId },
      }),
      this.postgres.refreshToken.updateMany({
        where: { id: dto.accountId },
        data: { revokedAt: new Date() },
      }),
    ]);

    return { message: 'Password changed successfully' };
  }

  async forgotPassword(dto: ForgotPasswordDto) {
    const account = await this.postgres.account.findUnique({
      where: { email: dto.email },
    });

    // Prevent account enumeration
    if (!account) {
      return { message: 'If email exists, reset instructions were sent' };
    }

    const token = randomUUID();
    const tokenHash = await this.hash(token);

    await this.postgres.passwordReset.create({
      data: {
        accountId: account.id,
        token: tokenHash,
        expiresAt: new Date(Date.now() + 15 * 60 * 1000),
        ipAddress: dto.ipAddress,
      },
    });

    return {
      message: 'If email exists, reset instructions were sent',
      // send rawToken via email
    };
  }

  async resetPassword(dto: ResetPasswordDto) {
    const resets = await this.postgres.passwordReset.findMany({
      where: {
        expiresAt: { gt: new Date() },
        usedAt: null,
      },
      include: { account: true },
    });

    let matchedReset: (typeof resets)[number] | null = null;

    for (const reset of resets) {
      const valid = await this.verify(dto.token, reset.token);
      if (valid) {
        matchedReset = reset;
        break;
      }
    }

    if (!matchedReset) {
      throw new BadRequestException('Invalid or expired reset token');
    }

    const strength = this.validatePasswordStrength(dto.newPassword);
    if (!strength.isValid) {
      throw new BadRequestException(strength.errors);
    }

    const newHash = await this.hash(dto.newPassword);

    await this.postgres.$transaction([
      this.postgres.account.update({
        where: { id: matchedReset.accountId },
        data: { passwordHash: newHash },
      }),
      this.postgres.passwordReset.update({
        where: { id: matchedReset.id },
        data: { usedAt: new Date() },
      }),
      this.postgres.session.deleteMany({
        where: { accountId: matchedReset.accountId },
      }),
      this.postgres.refreshToken.updateMany({
        where: { accountId: matchedReset.accountId },
        data: { revokedAt: new Date() },
      }),
    ]);

    return { message: 'Password reser successfully' };
  }
}
