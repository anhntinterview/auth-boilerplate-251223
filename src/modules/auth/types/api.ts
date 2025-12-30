import { Request } from 'express';

export interface AuthenticatedRequest extends Request {
  user?: {
    accountId: string;
    email: string;
    roles: string[];
    permissions: string[];
    sessionId: string;
  };
}

export interface PaginationQuery {
  page?: number;
  limit?: number;
  sortBy?: string;
  sortOrder?: 'asc' | 'desc';
}

export interface PaginatedResponse<T> {
  data: T[];
  meta: {
    total: number;
    page: number;
    limit: number;
    totalPages: number;
  };
}

export interface ApiResponse<T = unknown> {
  success: boolean;
  data?: T;
  message?: string;
  errors?: string[];
}

export interface ErrorDetails {
  field?: string;
  message: string;
  code?: string;
}
