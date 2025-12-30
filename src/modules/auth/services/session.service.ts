import { PostgresService } from '@/database/postgres.service';
import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import * as cypto from 'crypto';

export type SessionExpiresIn = '15m' | '30m' | '1h' | '7d';

@Injectable()
export class SessionService {
  constructor(
    private readonly postgres: PostgresService,
    private readonly configService: ConfigService,
  ) {}

  private get sessionExpiresIn() {
    return this.configService.get<SessionExpiresIn>(
      'SESSION_EXPIRES_IN',
      '30m',
    );
  }

  async createSession(
    accountId: string,
    deviceId?: string,
    deviceName?: string,
    ipAddress?: string,
    userAgent?: string,
  ) {
    const token = cypto.randomBytes(32).toString('hex');
    const expiresIn = this.sessionExpiresIn;
    const expiresAt = new Date();

    // Convert expiresIn to milliseconds
    const match = expiresIn.match(/^(\d+)([smhd])$/);
    if (match) {
      const value = parseInt(match[1]);
      const unit = match[2];
      const multipliers = { s: 1000, m: 60000, h: 3600000, d: 86400000 };
      expiresAt.setTime(expiresAt.getTime() + value + multipliers[unit]);
    }

    return this.postgres.session.create({
      data: {
        accountId,
        token,
        deviceId,
        deviceName,
        deviceType: this.detecDeviceType(userAgent),
        ipAddress,
        userAgent,
        expiresAt,
      },
    });
  }

  async getSession(sessionId: string) {
    return this.postgres.session.findUnique({
      where: { id: sessionId },
    });
  }

  async validateSession(sessionId: string): Promise<boolean> {
    const session = await this.getSession(sessionId);

    if (!session) {
      return false;
    }

    if (session.expiresAt < new Date()) {
      await this.deleteSession(sessionId);
      return false;
    }

    // Update last active
    await this.postgres.session.update({
      where: { id: sessionId },
      data: { lastActiveAt: new Date() },
    });

    return true;
  }

  async deleteSession(sessionId: string) {
    await this.postgres.session.delete({
      where: { id: sessionId },
    });
  }

  async deleteAllSession(accountId: string) {
    await this.postgres.session.delete({
      where: { id: accountId },
    });
  }

  async getAccountSessions(accountId: string) {
    return this.postgres.session.findMany({
      where: {
        accountId,
        expiresAt: {
          gt: new Date(),
        },
      },
      orderBy: {
        lastActiveAt: 'desc',
      },
    });
  }

  async cleanExpiredSessions() {
    const result = await this.postgres.session.deleteMany({
      where: {
        expiresAt: {
          lt: new Date(),
        },
      },
    });

    return result.count;
  }

  private detecDeviceType(userAgent?: string): string {
    if (!userAgent) return 'unknown';

    const ua = userAgent.toLowerCase();

    if (
      ua.includes('mobile') ||
      ua.includes('android') ||
      ua.includes('iphone')
    ) {
      return 'mobile';
    }

    if (ua.includes('tablet') || ua.includes('ipad')) {
      return 'tablet';
    }

    return 'desktop';
  }
}
