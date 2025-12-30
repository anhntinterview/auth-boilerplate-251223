import { PostgresService } from '@/database/postgres.service';
import { Injectable, UnauthorizedException } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { PassportStrategy } from '@nestjs/passport';
import { ExtractJwt, Strategy } from 'passport-jwt';
import { SessionService } from '../services/session.service';
import { Request } from 'express';

export interface AccessTokenPayload {
  sub: string;
  email: string;
  roles: string[];
  permissions: string[];
  sessionId: string;
  type: 'access';
}

@Injectable()
export class JwtStrategy extends PassportStrategy(Strategy, 'jwt') {
  constructor(
    private readonly configService: ConfigService,
    private readonly postgres: PostgresService,
    private readonly sessionService: SessionService,
  ) {
    super({
      jwtFromRequest: ExtractJwt.fromExtractors([
        // 1️⃣ Prioritize Authorization header (API / mobile)
        ExtractJwt.fromAuthHeaderAsBearerToken(),

        // 2️⃣ Fallback to cookie (Next.js RSC / browser)
        (req: Request): string | null => {
          const cookies = req.cookies as Record<string, unknown> | undefined;
          const token = cookies?.['access_token'];
          return typeof token === 'string' ? token : null;
        },
      ]),
      secretOrKey: configService.getOrThrow<string>('JWT_SECRET'),
      ignoreExpiration: false,
    });
  }

  async validate(payload: AccessTokenPayload) {
    const isSessionValid = await this.sessionService.validateSession(
      payload.sessionId,
    );

    if (!isSessionValid) {
      throw new UnauthorizedException('Session expired or invalid');
    }

    // Get account
    const account = await this.postgres.account.findUnique({
      where: { id: payload.sub },
      include: {
        roleAssignments: {
          include: {
            role: true,
          },
        },
      },
    });

    if (!account || account.status !== 'ACTIVE') {
      throw new UnauthorizedException('Account not found or inactive');
    }

    return {
      accountId: payload.sub,
      email: payload.email,
      roles: payload.roles,
      permissions: payload.permissions,
      sessionId: payload.sessionId,
    };
  }
}
