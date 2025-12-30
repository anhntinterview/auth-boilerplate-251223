import { createParamDecorator, ExecutionContext } from '@nestjs/common';
import { AuthUser, RequestWithUser } from '../types/user';

export const CurrentUser = createParamDecorator(
  <K extends keyof AuthUser>(
    data: K | undefined,
    ctx: ExecutionContext,
  ): AuthUser | AuthUser[K] | undefined => {
    const request = ctx.switchToHttp().getRequest<RequestWithUser>();

    const { user } = request;

    if (!user) {
      return undefined;
    }

    return data ? user[data] : user;
  },
);
