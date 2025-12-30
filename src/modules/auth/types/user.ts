export interface AuthUser {
  id: string;
  accountId: string;
  sessionId: string;
  email: string;
  roles: string[];
  permissions: string[];
}
export interface RequestWithUser {
  user?: AuthUser;
}
