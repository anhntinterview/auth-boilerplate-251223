import { Injectable, UnauthorizedException } from '@nestjs/common';
import { PassportStrategy } from '@nestjs/passport';
import { Strategy, Profile } from 'passport-google-oauth20';
import { ConfigService } from '@nestjs/config';
import { OAuthService } from '../services/oauth.service';
import { PostgresService } from '@/database/postgres.service';

@Injectable()
export class GoogleStrategy extends PassportStrategy(Strategy, 'google') {
  constructor(
    private readonly configService: ConfigService,
    private readonly oauthService: OAuthService,
    private readonly postgres: PostgresService,
  ) {
    super({
      clientID: configService.get<string>('GOOGLE_CLIENT_ID')!,
      clientSecret: configService.get<string>('GOOGLE_CLIENT_SECRET')!,
      callbackURL: configService.get<string>('GOOGLE_CALLBACK_URL')!,
      scope: ['email', 'profile'],
    });
  }

  async validate(accessToken: string, refreshToken: string, profile: Profile) {
    if (!profile.emails || !profile.emails.length) {
      throw new UnauthorizedException('Google account has no email');
    }

    const account = await this.oauthService.validateOAuthLogin(
      'GOOGLE',
      profile.id,
      {
        email: profile.emails[0].value,
        name: profile.displayName,
        avatar: profile.photos?.[0]?.value,
      },
      accessToken,
      refreshToken,
    );

    const accountWithRolesAndPermissions =
      await this.postgres.account.findUnique({
        where: { id: account.id },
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
      });

    if (!accountWithRolesAndPermissions) {
      throw new UnauthorizedException('Account not found');
    }

    // Extract roles
    const roles = accountWithRolesAndPermissions.roleAssignments.map(
      (ar) => ar.role.name,
    );

    // Extract permissions (from roles + direct permissions)
    const permissions = new Set<string>();

    // From roles
    accountWithRolesAndPermissions.roleAssignments.forEach((ar) => {
      ar.role.permissions.forEach((ap) => {
        permissions.add(`${ap.permission.resource}:${ap.permission.action}`);
      });
    });

    // Direct permissions
    accountWithRolesAndPermissions.permissions.forEach((ap) => {
      permissions.add(`${ap.permission.resource}:${ap.permission.action}`);
    });

    return {
      id: profile.id,
      email: profile.emails[0].value,
      given_name: profile.name?.givenName,
      family_name: profile.name?.familyName,
      picture: profile.photos?.[0]?.value,
      accountId: account.id,
      roles,
      permissions: Array.from(permissions),
    };
  }
}
