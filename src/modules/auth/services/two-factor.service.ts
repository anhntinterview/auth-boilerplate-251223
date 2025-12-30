import { MongoService } from '@/database/mongo.service';
import { PostgresService } from '@/database/postgres.service';
import {
  ForbiddenException,
  Injectable,
  NotFoundException,
} from '@nestjs/common';
import * as speakeasy from 'speakeasy';
import * as QRCode from 'qrcode';

/**
 * Enable / verify TOTP
 * Disable 2FA
 * Validate 2FA khi login
 * Write SecurityEvent (Mongo)
 */
@Injectable()
export class TwoFactorService {
  constructor(
    private readonly postgres: PostgresService,
    private readonly mongo: MongoService,
  ) {}

  async generateTOTPSecret(accountId: string) {
    const accont = await this.postgres.account.findUnique({
      where: { id: accountId },
    });

    if (!accont) throw new NotFoundException('Account not found');

    const secret = speakeasy.generateSecret({
      name: `AuthApp (${accont.email})`,
    });

    await this.postgres.twoFactorAuth.upsert({
      where: {
        accountId_method: { accountId, method: 'TOTP' },
      },
      update: {
        secret: secret.base32,
        enabled: false,
      },
      create: {
        accountId,
        method: 'TOTP',
        secret: secret.base32,
      },
    });

    if (!secret.otpauth_url) {
      throw new Error('Failed to generate OTP auth URL');
    }

    const qrCode = await QRCode.toDataURL(secret.otpauth_url);

    return {
      secret: secret.base32,
      qrCode,
    };
  }

  async verifyTOTP(accountId: string, token: string) {
    const tfa = await this.postgres.twoFactorAuth.findUnique({
      where: { accountId_method: { accountId, method: 'TOTP' } },
    });

    if (!tfa || !tfa.secret)
      throw new ForbiddenException('2FA not initialized');

    const valid = speakeasy.totp.verify({
      secret: tfa.secret,
      encoding: 'base32',
      token,
      window: 1,
    });

    if (!valid) {
      await this.mongo.securityEvent.create({
        data: {
          accountId,
          type: 'TWO_FACTOR_FAILED',
          severity: 'HIGH',
          description: 'Invalid TOTP code',
        },
      });
      throw new ForbiddenException('Invalid 2FA code');
    }

    await this.postgres.twoFactorAuth.update({
      where: { id: tfa.id },
      data: {
        enabled: true,
        verifiedAt: new Date(),
      },
    });

    return { verified: true };
  }

  async validateTOTP(accountId: string, token: string) {
    const tfa = await this.postgres.twoFactorAuth.findUnique({
      where: { accountId_method: { accountId, method: 'TOTP' } },
    });

    if (!tfa?.enabled || !tfa.secret) {
      throw new ForbiddenException('2FA not enabled');
    }

    return speakeasy.totp.verify({
      secret: tfa.secret,
      encoding: 'base32',
      token,
      window: 1,
    });
  }

  async disableTOTP(accountId: string) {
    await this.postgres.twoFactorAuth.deleteMany({
      where: { accountId, method: 'TOTP' },
    });

    await this.mongo.securityEvent.create({
      data: {
        accountId,
        type: 'TWO_FACTOR_DISABLED',
        severity: 'MEDIUM',
        description: 'Two-factor authentication disabled',
      },
    });
  }
}
