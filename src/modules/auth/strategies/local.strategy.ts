import { Injectable, UnauthorizedException } from '@nestjs/common';
import { PassportStrategy } from '@nestjs/passport';
import { Strategy } from 'passport-local';
import { AuthService } from '../services/auth.service';

@Injectable()
export class LocalStrategy extends PassportStrategy(Strategy, 'local') {
  constructor(private authService: AuthService) {
    super({
      usernameField: 'email',
      passwordField: 'password',
    });
  }

  async validate(email: string, password: string) {
    if (!email || !password) {
      throw new UnauthorizedException('Missing credentials');
    }

    /**
     * LocalStrategy need not self-trigger generate token
     * Only indentify credentials and return account
     */
    const account = await this.authService.validateAccount(email, password);
    if (!account) {
      throw new UnauthorizedException('Invalid credentials');
    }

    return account;
  }
}
