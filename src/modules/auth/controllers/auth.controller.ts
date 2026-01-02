import {
  Body,
  Controller,
  Get,
  HttpCode,
  HttpStatus,
  Param,
  Post,
  UseGuards,
  Delete,
  Patch,
} from '@nestjs/common';
import {
  ApiOperation,
  ApiTags,
  ApiResponse,
  ApiBearerAuth,
  ApiBadRequestResponse,
  ApiConflictResponse,
} from '@nestjs/swagger';
import { JwtAuthGuard } from '../guards/jwt-auth.guard';
import { RolesGuard } from '../guards/roles.guard';
import { PermissionGuard } from '../guards/permissions.guard';
import { AuthService } from '../services/auth.service';
import { SessionService } from '../services/session.service';
import { PasswordService } from '../services/password.service';
import { Public } from '../decorators/public.decorator';
import {
  ApiErrorDto,
  ChangePasswordDto,
  ForgotPasswordDto,
  PermissionCheckDto,
  RefreshTokenDto,
  RegisterDto,
  ResetPasswordDto,
  VerifyEmailDto,
} from '../dto';
import { CurrentUser } from '../decorators/current-user.decorator';
import type { AuthUser } from '../types/user';
import { RbacService } from '../services/rbac.service';
import { Roles } from '../decorators/roles.decorator';
import { Permissions } from '../decorators/permissions.decorator';

@ApiTags('Authentication')
@Controller('auth')
@UseGuards(JwtAuthGuard, RolesGuard, PermissionGuard)
export class AuthController {
  constructor(
    private readonly authService: AuthService,
    private readonly sessionService: SessionService,
    private readonly passwordSerive: PasswordService,
    private readonly rbacService: RbacService,
  ) {}

  @Public()
  @Post('register')
  @HttpCode(HttpStatus.CREATED)
  @ApiBadRequestResponse({ type: ApiErrorDto })
  @ApiConflictResponse({ type: ApiErrorDto })
  @ApiOperation({ summary: 'Register new account' })
  @ApiResponse({ status: 201, description: 'Account created successfully' })
  @ApiResponse({ status: 409, description: 'Email already exist' })
  async register(@Body() dto: RegisterDto) {
    console.log(`AUTH SERVICE REGISTER is running!!!`);
    console.log(`dto: `, dto);
    return this.authService.register(dto);
  }

  @Public()
  @Post('verify-email')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Verify email with code' })
  async verifyEmail(@Body() dto: VerifyEmailDto) {
    return this.authService.verifyEmail(dto);
  }

  @Public()
  @Post('login')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Refresh access token' })
  @ApiResponse({ status: 200, description: 'Token refreshed successfully' })
  @ApiResponse({ status: 401, description: 'Invalid refresh token' })
  async refreshToken(@Body() dto: RefreshTokenDto) {
    return this.authService.refreshToken(dto);
  }

  @Post('logout')
  @HttpCode(HttpStatus.OK)
  @ApiBearerAuth()
  @ApiOperation({ summary: 'Logout from current session' })
  async logout(
    @CurrentUser('accountId') accountId: string,
    @CurrentUser('sessionId') sessionId: string,
  ) {
    return this.authService.logout(accountId, sessionId);
  }

  @Post('logout-all')
  @HttpCode(HttpStatus.OK)
  @ApiBearerAuth()
  @ApiOperation({ summary: 'Logout from all sessions' })
  async logoutAll(@CurrentUser('accountId') accountId: string) {
    return this.authService.logout(accountId);
  }

  @Get('me')
  @ApiBearerAuth()
  @ApiOperation({ summary: 'Get current user profile' })
  getProfile(@CurrentUser() user: AuthUser) {
    return {
      accountId: user.accountId,
      email: user.email,
      roles: user.roles,
      permissions: user.permissions,
    };
  }

  @Get('sessions')
  @ApiBearerAuth()
  @ApiOperation({ summary: 'Get all active sessions' })
  async getSessions(@CurrentUser('accountId') accountId: string) {
    return this.sessionService.getAccountSessions(accountId);
  }

  @Delete('session/:sessionId')
  @HttpCode(HttpStatus.OK)
  @ApiBearerAuth()
  @ApiOperation({ summary: 'Delete specific session' })
  async deleteSession(@Param('sessionId') sessionId: string) {
    await this.sessionService.deleteSession(sessionId);
    return { message: 'Session deleted successfully' };
  }

  @Patch('password')
  @HttpCode(HttpStatus.OK)
  @ApiBearerAuth()
  @ApiOperation({ summary: 'Change password' })
  async changePassword(@Body() dto: ChangePasswordDto) {
    return await this.passwordSerive.changePassword(dto);
  }

  @Public()
  @Post('forgot-password')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Forgot password' })
  async forgotPassword(@Body() dto: ForgotPasswordDto) {
    return await this.passwordSerive.forgotPassword(dto);
  }

  @Public()
  @Post('reset-password')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Reset password with token' })
  async resetPassword(@Body() dto: ResetPasswordDto) {
    return await this.passwordSerive.resetPassword(dto);
  }

  @Get('admin-only')
  @ApiBearerAuth()
  @Roles('admin', 'owner')
  @ApiOperation({ summary: 'Admin only endpoint example' })
  async adminOnly(@CurrentUser('accountId') accountId: string) {
    return await this.rbacService.adminOnly(accountId);
  }

  @Get('permission-check')
  @ApiBearerAuth()
  @Permissions('product:read', 'product:write')
  @ApiOperation({ summary: 'Permission check' })
  async permissionCheck(dto: PermissionCheckDto) {
    return this.rbacService.permissionCheck(dto);
  }
}
