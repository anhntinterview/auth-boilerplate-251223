import { Controller, Get, Req, Res, UseGuards } from '@nestjs/common';
import { ApiTags } from '@nestjs/swagger';
import { GoogleAuthGuard } from '../guards/google-auth.guard';
import { AuthService } from '../services/auth.service';
import { ConfigService } from '@nestjs/config';
import { Public } from '../decorators/public.decorator';
import type { Request, Response } from 'express';

interface GoogleRequest extends Request {
  user: {
    id: string;
    email: string;
    given_name?: string;
    family_name?: string;
    picture?: string;
    // add fields from database
    accountId: string;
    roles: string[];
    permissions: string[];
  };
}

@ApiTags('Google Auth')
@Controller('auth/google')
@Public()
export class GoogleAuthController {
  constructor(
    private readonly authService: AuthService,
    private readonly configService: ConfigService,
  ) {}

  /**
   * Step 1: Redirect to Google
   */
  // === Google OAuth2 ===
  @Public()
  @Get()
  @UseGuards(GoogleAuthGuard)
  googleLogin() {
    // passport-google-oauth20 handles redirect
  }

  @Public()
  @Get('/callback')
  @UseGuards(GoogleAuthGuard)
  async googleCallback(
    @Req() req: GoogleRequest,
    @Res({ passthrough: true }) res: Response,
  ) {
    const userAgent =
      typeof req.headers['user-agent'] === 'string'
        ? req.headers['user-agent']
        : undefined;

    const tokens = await this.authService.handleGoogleOAuthLogin(
      req.user,
      req.ip,
      userAgent,
    );

    const isProd = this.configService.get('NODE_ENV') === 'production';

    res.cookie('access_token', tokens.accessToken, {
      httpOnly: true,
      secure: isProd,
      sameSite: 'lax',
      maxAge: 15 * 60 * 1000,
      path: '/',
    });

    res.cookie('refresh_token', tokens.refreshToken, {
      httpOnly: true,
      secure: isProd,
      sameSite: 'lax',
      maxAge: 30 * 24 * 60 * 60 * 1000,
      path: '/auth/refresh',
    });

    return res.redirect(`${this.configService.get('FRONTEND_URL')}/dashboard`);
  }
}
