import { MongoService } from '@/database/mongo.service';
import { PostgresService } from '@/database/postgres.service';
import { Injectable, UnauthorizedException } from '@nestjs/common';
import { OAuthProviderType, AccountStatus } from '@prisma/postgres';

export type OAuthProfile = Record<string, any> & {
  email?: string;
  displayName?: string;
  avatar?: string;
};

@Injectable()
export class OAuthService {
  constructor(
    private readonly postgres: PostgresService,
    private readonly mongo: MongoService,
  ) {}

  private async assignDefaultRoleAndResolvePermissions(accountId: string) {
    // 1. Ensure account has at least one role
    const existingRoles = await this.postgres.accountRole.findMany({
      where: { accountId },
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
    });

    let roles = existingRoles;

    if (roles.length === 0) {
      const defaultRole = await this.postgres.role.findFirst({
        where: { name: 'user', active: true },
      });

      if (!defaultRole) {
        throw new Error('Default role "user" not found');
      }

      await this.postgres.accountRole.create({
        data: {
          accountId,
          roleId: defaultRole.id,
        },
      });

      // reload roles with permissions
      roles = await this.postgres.accountRole.findMany({
        where: { accountId },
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
      });
    }

    // 2. Resolve permissions from roles
    const permissions = roles.flatMap((ar) =>
      ar.role.permissions.map((rp) => rp.permission),
    );

    return {
      roles: roles.map((ar) => ({
        id: ar.role.id,
        name: ar.role.name,
        level: ar.role.level,
      })),
      permissions: permissions.map((p) => ({
        id: p.id,
        resource: p.resource,
        action: p.action,
      })),
    };
  }

  async validateOAuthLogin(
    provider: OAuthProviderType,
    providerId: string,
    profile: OAuthProfile,
    accessToken?: string,
    refreshToken?: string,
  ) {
    const oauth = await this.postgres.oAuthProvider.findUnique({
      where: {
        provider_providerId: {
          provider,
          providerId,
        },
      },
      include: { account: true },
    });
    // ===============================
    // EXISTING OAUTH
    // ===============================
    if (oauth) {
      if (!oauth.account || oauth.account.status !== AccountStatus.ACTIVE) {
        throw new UnauthorizedException('Account is not active');
      }

      // 🔐 ENSURE DEFAULT ROLE & PERMISSION
      await this.assignDefaultRoleAndResolvePermissions(oauth.accountId);

      await this.mongo.loginHistory.create({
        data: {
          accountId: oauth.accountId,
          success: true,
          metadata: { provider },
        },
      });

      await this.mongo.auditLog.create({
        data: {
          accountId: oauth.accountId,
          action: 'OAUTH_LOGIN',
          resource: 'AUTH',
          metadata: { provider },
        },
      });

      return oauth.account;
    }

    // ===============================
    // NEW OAUTH ACCOUNT
    // ===============================
    if (!profile.email) {
      throw new UnauthorizedException('OAuth profile missing email');
    }

    // CREATE ACCOUNT WITH DEFAULT ROLE
    const account = await this.postgres.$transaction(async (tx) => {
      const newAccount = await tx.account.create({
        data: {
          email: profile.email!,
          emailVerified: true,
          status: AccountStatus.ACTIVE,
          oauthProviders: {
            create: {
              provider,
              providerId,
              accessToken,
              refreshToken,
              profile: profile as Record<string, any>, // Prisma Json
            },
          },
        },
      });

      await tx.user.create({
        data: {
          email: profile.email,
          firstName: profile.displayName?.split(' ')[0] || '',
          lastName: profile.displayName?.split(' ').slice(1).join(' ') || '',
          type: 'CUSTOMER',
          accountId: newAccount.id,
        },
      });

      // ASSIGN DEFAULT ROLE
      const defaultRole = await tx.role.findFirst({
        where: { name: 'user', active: true },
      });

      if (defaultRole) {
        await tx.accountRole.create({
          data: {
            accountId: newAccount.id,
            roleId: defaultRole.id,
          },
        });
      }

      return newAccount;
    });

    // 🔐 ENSURE ROLE & PERMISSION (SAME AS EXISTING)
    await this.assignDefaultRoleAndResolvePermissions(account.id);

    await this.mongo.loginHistory.create({
      data: {
        accountId: account.id,
        success: true,
        metadata: { provider },
      },
    });

    await this.mongo.auditLog.create({
      data: {
        accountId: account.id,
        action: 'OAUTH_REGISTER',
        resource: 'AUTH',
        metadata: { provider },
      },
    });

    return account;
  }
}
