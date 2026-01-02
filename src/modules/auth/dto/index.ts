import {
  IsBoolean,
  IsEmail,
  IsEnum,
  IsNumber,
  IsOptional,
  IsString,
  Length,
  MinLength,
} from 'class-validator';
import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';

export class VerifyEmailDto {
  @IsEmail()
  email: string;

  @IsString()
  @Length(6, 6)
  code: string;
}

export class ApiErrorDto {
  @ApiProperty({ example: 'User already exists' })
  message: string;

  @ApiProperty({ example: 'USER_EXISTS' })
  code: string;
}

// === Authentication DTO ===

export class LoginDto {
  @ApiProperty({ example: 'user@example.com' })
  @IsEmail()
  email: string;

  @ApiProperty({ example: 'Password123!' })
  @IsString()
  @MinLength(8)
  password: string;

  @ApiProperty({ required: false })
  @IsOptional()
  @IsString()
  deviceId?: string;

  @ApiProperty({ required: false })
  @IsOptional()
  @IsString()
  deviceName?: string;
}

export class RegisterDto {
  @ApiProperty({
    type: String,
    example: 'user@example.com',
  })
  @IsEmail()
  email: string;

  @ApiProperty({
    type: String,
    example: 'Password123!',
    minLength: 8,
  })
  @IsString()
  @MinLength(8)
  password: string;

  @ApiProperty({
    type: String,
    example: 'John',
  })
  @IsString()
  firstName: string;

  @ApiPropertyOptional({
    type: String,
    example: 'Doe',
  })
  @IsOptional()
  @IsString()
  lastName?: string;

  @ApiPropertyOptional({
    type: String,
    example: '+84999999999',
    description: 'Phone number in E.164 format',
  })
  @IsOptional()
  @IsString()
  phone?: string;

  @ApiProperty({
    enum: ['CUSTOMER', 'LEAD'],
    example: 'CUSTOMER',
  })
  @IsEnum(['CUSTOMER', 'LEAD'])
  userType: 'CUSTOMER' | 'LEAD';
}

export class RefreshTokenDto {
  @ApiProperty()
  @IsString()
  refreshToken: string;
}

export class ChangePasswordDto {
  @ApiProperty()
  @IsString()
  accountId: string;

  @ApiProperty()
  @IsString()
  currentPassword: string;

  @ApiProperty()
  @IsString()
  @MinLength(8)
  newPassword: string;
}

export class ForgotPasswordDto {
  @ApiProperty()
  @IsEmail()
  email: string;

  @ApiProperty()
  @IsOptional()
  @IsEmail()
  ipAddress?: string;
}

export class ResetPasswordDto {
  @ApiProperty()
  @IsString()
  token: string;

  @ApiProperty()
  @IsString()
  @MinLength(8)
  newPassword: string;
}

export class PermissionCheckDto {
  @ApiProperty()
  @IsString()
  accountId: string;

  @ApiProperty()
  @IsString()
  resource: string;

  @ApiProperty()
  @IsString()
  action: string;
}

// === RBAC / Authorization DTO ===

export class CreateRoleDto {
  @ApiProperty()
  @IsString()
  name: string;

  @ApiProperty()
  @IsString()
  displayName: string;

  @ApiProperty()
  @IsOptional()
  @IsString()
  description?: string;

  @ApiProperty()
  @IsOptional()
  @IsNumber()
  level?: number;
}

export class UpdateRoleDto {
  @ApiProperty()
  @IsOptional()
  @IsString()
  displayName?: string;

  @ApiProperty()
  @IsOptional()
  @IsString()
  description?: string;

  @ApiProperty()
  @IsOptional()
  @IsNumber()
  level?: number;

  @ApiProperty()
  @IsOptional()
  @IsBoolean()
  active?: boolean;
}

export class CreatePermissionDto {
  @ApiProperty()
  @IsString()
  resource: string;

  @ApiProperty()
  @IsString()
  action: string;

  @ApiProperty()
  @IsOptional()
  @IsString()
  description?: string;
}
