import { Injectable, UnauthorizedException } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { PassportStrategy } from '@nestjs/passport';
import { Strategy } from 'passport-jwt';
import { Request } from 'express';

export interface RefreshTokenPayload {
  sub: string;
  refreshToken: string;
}

interface RefreshTokenRequestBody {
  refreshToken: string;
}

type RefreshTokenRequest = Request<
  Record<string, never>,
  unknown,
  RefreshTokenRequestBody
>;

@Injectable()
export class JwtRefreshStrategy extends PassportStrategy(
  Strategy,
  'jwt-refresh',
) {
  constructor(configService: ConfigService) {
    super({
      jwtFromRequest: (req: RefreshTokenRequest) =>
        req.body?.refreshToken ?? null,
      secretOrKey: configService.getOrThrow<string>('JWT_REFRESH_SECRET'),
      passReqToCallback: true,
    });
  }

  validate(req: RefreshTokenRequest, payload: RefreshTokenPayload) {
    const { refreshToken } = req.body;

    if (!refreshToken) {
      throw new UnauthorizedException('Refresh token not provided');
    }

    return {
      accountId: payload.sub,
      refreshToken,
    };
  }
}
