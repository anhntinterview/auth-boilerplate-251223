import { MongoService } from '@/database/mongo.service';
import { PostgresService } from '@/database/postgres.service';
import {
  ConflictException,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import { PasswordService } from './password.service';
import { AccountWithPermissions, TokenService } from './token.service';
import { SessionService } from './session.service';
import { ConfigService } from '@nestjs/config';
import { LoginDto, RefreshTokenDto, RegisterDto } from '../dto';
import { AccountStatus } from '@prisma/postgres';

interface GoogleProfile {
  id: string;
  email: string;
  given_name?: string;
  family_name?: string;
  picture?: string;
  // Fields from database (populated by GoogleStrategy)
  accountId: string;
  roles: string[];
  permissions: string[];
}

@Injectable()
export class AuthService {
  constructor(
    private readonly postgres: PostgresService,
    private readonly mongo: MongoService,
    private readonly passwordService: PasswordService,
    private readonly tokenService: TokenService,
    private readonly sessionService: SessionService,
    private readonly configService: ConfigService,
  ) {}

  async register(dto: RegisterDto) {
    // Check if email exists
    const existingAccount = await this.postgres.account.findUnique({
      where: { email: dto.email },
    });

    if (existingAccount) {
      throw new ConflictException('Email already resgistered');
    }

    // Hash password
    const passwordHash = await this.passwordService.hash(dto.password);

    // Create account with transaction
    const account = await this.postgres.$transaction(async (tx) => {
      const newAccount = await tx.account.create({
        data: {
          email: dto.email,
          passwordHash,
          status: AccountStatus.PENDING_VERIFICATION,
        },
      });

      // Create user profile based on type
      if (dto.userType === 'CUSTOMER' || dto.userType === 'LEAD') {
        await tx.user.create({
          data: {
            firstName: dto.firstName,
            lastName: dto.lastName,
            email: dto.email,
            phone: dto.phone,
            type: dto.userType,
            accountId: newAccount.id,
          },
        });
      }

      // Assign default role
      const defaultRole = await tx.role.findFirst({
        where: { name: 'user' },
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

    // log audit
    await this.mongo.auditLog.create({
      data: {
        accountId: account.id,
        action: 'REGISTER',
        resource: 'account',
        resourceId: account.id,
        metadata: { email: dto.email },
      },
    });

    // TODO: send verification email

    return {
      message: 'Registration successfully. Please verify your email.',
      accountId: account.id,
    };
  }

  async login(dto: LoginDto, ipAddress?: string, userAgent?: string) {
    const account = await this.postgres.account.findUnique({
      where: { email: dto.email },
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

    if (!account) {
      await this.logFailedLogin(
        null,
        dto.email,
        ipAddress,
        'ACCOUNT_NOT_FOUND',
      );
      throw new UnauthorizedException('Invalid credentials');
    }

    // Check account status
    if (account.status === AccountStatus.LOCKED) {
      if (account.lockedUntil && account.lockedUntil > new Date()) {
        throw new UnauthorizedException(
          'Account is locked. Please try again later',
        );
      }
      // Auto-unlock if lock period expired
      await this.postgres.account.update({
        where: { id: account.id },
        data: {
          status: AccountStatus.ACTIVE,
          lockedUntil: null,
          failedLoginCount: 0,
        },
      });
    }

    if (account.status !== AccountStatus.ACTIVE) {
      throw new UnauthorizedException('Account is not active');
    }

    // Verify password
    if (account.passwordHash !== null) {
      const isPasswordValid = await this.passwordService.verify(
        dto.password,
        account.passwordHash,
      );
      if (!isPasswordValid && ipAddress) {
        await this.handleFailedLogin(account.id, dto.email, ipAddress);
        throw new UnauthorizedException('Invalid credentials');
      }
    }

    // Reset failed login count
    await this.postgres.account.update({
      where: { id: account.id },
      data: {
        failedLoginCount: 0,
        lastLoginAt: new Date(),
        lastLoginIp: ipAddress,
      },
    });

    // Create session
    const session = await this.sessionService.createSession(
      account.id,
      dto.deviceId,
      dto.deviceName,
      ipAddress,
      userAgent,
    );

    // Generate tokens
    const tokens = await this.tokenService.generateTokens({
      accountId: account.id,
      email: account.email,
      roles: account.roleAssignments.map((ar) => ar.role.name),
      permissions: this.extractPermissions(account),
      sessionId: session.id,
    });

    // Log successful login
    await this.mongo.loginHistory.create({
      data: {
        accountId: account.id,
        success: true,
        ipAddress,
        userAgent,
        deviceId: dto.deviceId,
        deviceName: dto.deviceName,
      },
    });

    await this.mongo.auditLog.create({
      data: {
        accountId: account.id,
        action: 'LOGIN',
        resource: 'account',
        resourceId: account.id,
        ipAddress,
        userAgent,
      },
    });

    return {
      accessToken: tokens.accessToken,
      refreshToken: tokens.refreshToken,
      expiresIn: tokens.expiresIn,
      account: {
        id: account.id,
        email: account.email,
        status: account.status,
      },
    };
  }

  // ===================================================
  // GOOGLE OAUTH - SIMPLIFIED & OPTIMIZED
  // ===================================================

  /**
   * Handle Google OAuth login
   * Profile already contains accountId, roles, permissions from GoogleStrategy
   */
  async handleGoogleOAuthLogin(
    profile: GoogleProfile,
    ipAddress?: string,
    userAgent?: string,
  ): Promise<{
    accessToken: string;
    refreshToken: string;
  }> {
    const accountId = profile.accountId;

    if (!accountId) {
      throw new UnauthorizedException('Invalid OAuth profile');
    }

    // Verify account is still active (double-check)
    const account = await this.postgres.account.findUnique({
      where: { id: accountId },
      select: { id: true, email: true, status: true },
    });

    if (!account || account.status !== AccountStatus.ACTIVE) {
      throw new UnauthorizedException('Account is not active');
    }

    // Update last login info
    await this.postgres.account.update({
      where: { id: accountId },
      data: {
        lastLoginAt: new Date(),
        lastLoginIp: ipAddress,
        failedLoginCount: 0,
      },
    });

    // Create session
    const session = await this.sessionService.createSession(
      accountId,
      undefined, // OAuth doesn't have deviceId
      'Google OAuth',
      ipAddress,
      userAgent,
    );

    // Generate tokens using roles & permissions from GoogleStrategy
    const tokens = await this.tokenService.generateTokens({
      accountId: accountId,
      email: profile.email,
      roles: profile.roles, // Already extracted by GoogleStrategy
      permissions: profile.permissions, // Already extracted by GoogleStrategy
      sessionId: session.id,
    });

    // Log login history
    await this.mongo.loginHistory.create({
      data: {
        accountId: accountId,
        success: true,
        ipAddress,
        userAgent,
        metadata: { provider: 'GOOGLE' },
      },
    });

    await this.mongo.auditLog.create({
      data: {
        accountId: accountId,
        action: 'OAUTH_LOGIN_SUCCESS',
        resource: 'AUTH',
        metadata: { provider: 'GOOGLE' },
        ipAddress,
        userAgent,
      },
    });

    return {
      accessToken: tokens.accessToken,
      refreshToken: tokens.refreshToken,
    };
  }

  async refreshToken(dto: RefreshTokenDto) {
    const payload = await this.tokenService.verifyRefreshToken(
      dto.refreshToken,
    );

    const account = await this.postgres.account.findUnique({
      where: { id: payload.accountId },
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

    if (!account || account.status !== AccountStatus.ACTIVE) {
      throw new UnauthorizedException('Invalid refresh token');
    }

    // Generate new tokens
    const tokens = await this.tokenService.generateTokens({
      accountId: account.id,
      email: account.email,
      roles: account.roleAssignments.map((ar) => ar.role.name),
      permissions: this.extractPermissions(account),
      sessionId: payload.sessionId,
    });

    // Revoke old refresh token
    await this.tokenService.revokeRefreshToken(
      dto.refreshToken,
      tokens.refreshToken,
    );

    return {
      accessToken: tokens.accessToken,
      refreshToken: tokens.refreshToken,
      expiresIn: tokens.expiresIn,
    };
  }

  async logout(accountId: string, sessionId?: string) {
    if (sessionId) {
      await this.sessionService.deleteSession(sessionId);
    } else {
      await this.sessionService.deleteAllSession(accountId);
    }

    await this.mongo.auditLog.create({
      data: {
        accountId,
        action: 'LOGOUT',
        resource: 'account',
        resourceId: accountId,
      },
    });

    return { message: 'Logout successful' };
  }

  private async handleFailedLogin(
    accountId: string,
    email: string,
    ipAddress: string,
  ) {
    const account = await this.postgres.account.update({
      where: { id: accountId },
      data: {
        failedLoginCount: { increment: 1 },
      },
    });

    const maxAttempts = this.configService.get<number>('MAX_LOGIN_ATTEMPTS', 5);
    const lockDuration = this.configService.get<number>(
      'LOCK_DURATION_MINUTES',
      30,
    );

    if (account.failedLoginCount >= maxAttempts) {
      await this.postgres.account.update({
        where: { id: accountId },
        data: {
          status: AccountStatus.LOCKED,
          lockedUntil: new Date(Date.now() + lockDuration * 60 * 1000),
        },
      });

      await this.mongo.securityEvent.create({
        data: {
          accountId,
          type: 'ACCOUNT_LOCKED',
          severity: 'HIGH',
          description: `Account locked due to ${maxAttempts} failed login attempts`,
          ipAddress,
        },
      });
    }
    await this.logFailedLogin(accountId, email, ipAddress, 'INVALID_PASSWORD');
  }

  private async logFailedLogin(
    accountId: string | null,
    email: string,
    ipAddress?: string,
    reason?: string,
  ) {
    await this.mongo.loginHistory.create({
      data: {
        accountId: accountId || 'unknown',
        success: false,
        ipAddress,
        failReason: reason,
        metadata: { email },
      },
    });
  }

  private extractPermissions(account: AccountWithPermissions): string[] {
    const permissions = new Set<string>();

    // From roles
    account.roleAssignments.forEach((ar) => {
      ar.role.permissions.forEach((rp) => {
        permissions.add(`${rp.permission.resource}:${rp.permission.action}`);
      });
    });

    // Direct permissions
    account.permissions.forEach((ap) => {
      permissions.add(`${ap.permission.resource}:${ap.permission.action}`);
    });

    return Array.from(permissions);
  }

  async validateAccount(email: string, password: string) {
    const account = await this.postgres.account.findUnique({
      where: { email },
    });

    if (!account || !account.passwordHash) {
      return null;
    }

    if (account.status !== AccountStatus.ACTIVE) {
      return null;
    }

    const isValid = await this.passwordService.verify(
      password,
      account.passwordHash,
    );

    if (!isValid) {
      return null;
    }

    return account;
  }
}
