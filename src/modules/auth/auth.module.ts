import { DatabaseModule } from '@/database/database.module';
import { Module } from '@nestjs/common';
import { ConfigModule, ConfigService } from '@nestjs/config';
import { JwtModule } from '@nestjs/jwt';
import { PassportModule } from '@nestjs/passport';
import { AuthController } from './controllers/auth.controller';
import { RbacController } from './controllers/rbac.controller';
import { AuthService } from './services/auth.service';
import { TokenService } from './services/token.service';
import { PasswordService } from './services/password.service';
import { SessionService } from './services/session.service';
import { JwtStrategy } from './strategies/jwt.strategy';
import { JwtRefreshStrategy } from './strategies/jwt-refresh.strategy';
import { LocalStrategy } from './strategies/local.strategy';
import { JwtAuthGuard } from './guards/jwt-auth.guard';
import { RolesGuard } from './guards/roles.guard';
import { PermissionGuard } from './guards/permissions.guard';
import { TwoFactorService } from './services/two-factor.service';
import { GoogleStrategy } from './strategies/google.strategy';
import { OAuthService } from './services/oauth.service';
import { RbacService } from './services/rbac.service';
import { GoogleAuthController } from './controllers/google-auth.controller';
import { GoogleAuthGuard } from './guards/google-auth.guard';
import { EmailQueueModule } from '../email-queue/email-queue.module';

@Module({
  imports: [
    EmailQueueModule,
    DatabaseModule,
    PassportModule.register({ defaultStrategy: 'jwt' }),
    JwtModule.registerAsync({
      imports: [ConfigModule], // MANDATORY
      inject: [ConfigService],
      useFactory: (config: ConfigService) => ({
        secret: config.get<string>('JWT_SECRET'),
        signOptions: {
          expiresIn: '15m',
        },
      }),
    }),
  ],
  controllers: [AuthController, GoogleAuthController, RbacController],
  providers: [
    // Services
    AuthService,
    TokenService,
    PasswordService,
    SessionService,
    OAuthService,
    TwoFactorService,
    RbacService,

    // Strategies
    JwtStrategy,
    JwtRefreshStrategy,
    LocalStrategy,
    GoogleStrategy,

    // Guards
    GoogleAuthGuard,
    JwtAuthGuard,
    RolesGuard,
    PermissionGuard,
  ],
  exports: [
    AuthService,
    TokenService,
    SessionService,
    JwtAuthGuard,
    RolesGuard,
    PermissionGuard,
  ],
})
export class AuthModule {}
