import { PostgresService } from '@/database/postgres.service';
import { Injectable, UnauthorizedException } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { JwtService } from '@nestjs/jwt';
import * as crypto from 'crypto';
import { Prisma } from '@prisma/postgres';

export interface TokenPayload {
  accountId: string;
  email: string;
  roles: string[];
  permissions: string[];
  sessionId: string;
}

export interface AccessTokenPayload {
  sub: string;
  email: string;
  roles: string[];
  permissions: string[];
  sessionId: string;
  type: 'access';
}

export type JwtExpiresIn = '15m' | '30m' | '1h' | '7d';

export type AccountWithPermissions = Prisma.AccountGetPayload<{
  include: {
    roleAssignments: {
      include: {
        role: {
          include: {
            permissions: {
              include: {
                permission: true;
              };
            };
          };
        };
      };
    };
    permissions: {
      include: {
        permission: true;
      };
    };
  };
}>;

@Injectable()
export class TokenService {
  constructor(
    private readonly jwtService: JwtService,
    private readonly configService: ConfigService,
    private readonly postgres: PostgresService,
  ) {}

  private get accessTokenExpiresIn() {
    return this.configService.get<JwtExpiresIn>('JWT_EXPIRES_IN', '15m');
  }

  async generateTokens(payload: TokenPayload) {
    const [accessToken, refreshToken] = await Promise.all([
      this.generateAccessToken(payload),
      this.generateRefreshToken(payload),
    ]);

    return {
      accessToken,
      refreshToken,
      expiresIn: this.accessTokenExpiresIn,
      tokenType: 'Bearer',
    };
  }

  private async generateAccessToken(payload: TokenPayload): Promise<string> {
    return this.jwtService.signAsync(
      {
        sub: payload.accountId,
        email: payload.email,
        roles: payload.roles,
        permissions: payload.permissions,
        sessionId: payload.sessionId,
        type: 'access',
      },
      {
        secret: this.configService.get<string>('JWT_SECRET'),
        expiresIn: this.accessTokenExpiresIn,
      },
    );
  }

  private async generateRefreshToken(payload: TokenPayload): Promise<string> {
    const token = crypto.randomBytes(32).toString('hex');
    const expiresIn = this.configService.get<string>(
      'JWT_REFRESH_EXPIRES_IN',
      '7d',
    );
    const expiresAt = new Date();

    // Convert expiresIn to milliseconds
    const match = expiresIn.match(/^(\d+)([smhd])$/);
    if (match) {
      const value = parseInt(match[1]);
      const unit = match[2];
      const multipliers = { s: 1000, m: 60000, h: 3600000, d: 86400000 };
      expiresAt.setTime(expiresAt.getTime() + value * multipliers[unit]);
    }

    await this.postgres.refreshToken.create({
      data: {
        accountId: payload.accountId,
        token,
        expiresAt,
      },
    });

    return token;
  }

  async verifyAccessToken(token: string): Promise<TokenPayload> {
    try {
      const decoded = await this.jwtService.verifyAsync<AccessTokenPayload>(
        token,
        {
          secret: this.configService.get<string>('JWT_SECRET'),
        },
      );

      if (decoded.type !== 'access') {
        throw new UnauthorizedException('Invalid token type');
      }

      return {
        accountId: decoded.sub,
        email: decoded.email,
        roles: decoded.roles ?? [],
        permissions: decoded.permissions ?? [],
        sessionId: decoded.sessionId ?? '',
      };
    } catch (error) {
      throw new UnauthorizedException(`Invalid or expired token: ${error}`);
    }
  }

  async verifyRefreshToken(token: string): Promise<TokenPayload> {
    const refreshToken = await this.postgres.refreshToken.findUnique({
      where: { token },
      include: {
        account: {
          include: {
            roleAssignments: {
              include: {
                role: {
                  include: {
                    permissions: {
                      include: {
                        permission: true,
                      },
                    },
                  },
                },
              },
            },
            permissions: {
              include: {
                permission: true,
              },
            },
          },
        },
      },
    });

    if (!refreshToken) {
      throw new UnauthorizedException('Invalid refresh token');
    }

    if (refreshToken.revokedAt) {
      throw new UnauthorizedException('Refresh token has been revoked');
    }

    if (refreshToken.expiresAt < new Date()) {
      throw new UnauthorizedException('Refresh token has expired');
    }

    const account = refreshToken.account;
    const roles = account.roleAssignments.map((ar) => ar.role.name);
    const permissions = this.extractPermission(account);

    return {
      accountId: account.id,
      email: account.email,
      roles,
      permissions,
      sessionId: '', // Will be assigned in service
    };
  }

  async revokeRefreshToken(oldToken: string, newToken?: string) {
    await this.postgres.refreshToken.update({
      where: { token: oldToken },
      data: {
        revokedAt: new Date(),
        replacedBy: newToken,
      },
    });
  }

  private extractPermission(account: AccountWithPermissions): string[] {
    const permissions = new Set<string>();

    account.roleAssignments.forEach((ar) => {
      ar.role.permissions.forEach((rp) => {
        permissions.add(`${rp.permission.resource}:${rp.permission.action}`);
      });
    });

    account.permissions.forEach((ap) => {
      permissions.add(`${ap.permission.resource}:${ap.permission.action}`);
    });

    return Array.from(permissions);
  }
}
