import { Test, TestingModule } from '@nestjs/testing';
import { ConfigModule } from '@nestjs/config';
import { AuthService } from '../../src/modules/auth/services/auth.service';
import { PasswordService } from '../../src/modules/auth/services/password.service';
import { TokenService } from '../../src/modules/auth/services/token.service';
import { SessionService } from '../../src/modules/auth/services/session.service';
import { UnauthorizedException, ConflictException } from '@nestjs/common';
import { PostgresService } from '@/database/postgres.service';
import { MongoService } from '@/database/mongo.service';

describe('AuthService', () => {
  let service: AuthService;
  let postgres: PostgresService;
  let prismaMongo: MongoService;
  let passwordService: PasswordService;

  const mockpostgres = {
    account: {
      findUnique: jest.fn(),
      create: jest.fn(),
      update: jest.fn(),
    },
    user: {
      create: jest.fn(),
    },
    role: {
      findFirst: jest.fn(),
    },
    accountRole: {
      create: jest.fn(),
    },
    $transaction: jest.fn((callback) => callback(mockpostgres)),
  };

  const mockPrismaMongo = {
    auditLog: {
      create: jest.fn(),
    },
    loginHistory: {
      create: jest.fn(),
    },
    securityEvent: {
      create: jest.fn(),
    },
  };

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      imports: [ConfigModule],
      providers: [
        AuthService,
        PasswordService,
        TokenService,
        SessionService,
        {
          provide: postgresService,
          useValue: mockpostgres,
        },
        {
          provide: PrismaMongoService,
          useValue: mockPrismaMongo,
        },
      ],
    }).compile();

    service = module.get<AuthService>(AuthService);
    postgres = module.get<postgresService>(postgresService);
    prismaMongo = module.get<PrismaMongoService>(PrismaMongoService);
    passwordService = module.get<PasswordService>(PasswordService);
  });

  afterEach(() => {
    jest.clearAllMocks();
  });

  describe('register', () => {
    it('should register a new user successfully', async () => {
      const registerDto = {
        email: 'test@example.com',
        password: 'Test123!@#',
        firstName: 'Test',
        lastName: 'User',
        userType: 'CUSTOMER' as const,
      };

      mockpostgres.account.findUnique.mockResolvedValue(null);
      mockpostgres.account.create.mockResolvedValue({
        id: 'account-id',
        email: registerDto.email,
      });
      mockpostgres.role.findFirst.mockResolvedValue({
        id: 'role-id',
        name: 'user',
      });

      const result = await service.register(registerDto);

      expect(result).toHaveProperty('message');
      expect(result).toHaveProperty('accountId');
      expect(mockpostgres.account.findUnique).toHaveBeenCalledWith({
        where: { email: registerDto.email },
      });
    });

    it('should throw ConflictException if email already exists', async () => {
      const registerDto = {
        email: 'existing@example.com',
        password: 'Test123!@#',
        firstName: 'Test',
        userType: 'CUSTOMER' as const,
      };

      mockpostgres.account.findUnique.mockResolvedValue({
        id: 'existing-id',
        email: registerDto.email,
      });

      await expect(service.register(registerDto)).rejects.toThrow(
        ConflictException,
      );
    });
  });

  describe('login', () => {
    it('should login successfully with valid credentials', async () => {
      const loginDto = {
        email: 'test@example.com',
        password: 'Test123!@#',
      };

      const mockAccount = {
        id: 'account-id',
        email: loginDto.email,
        passwordHash: 'hashed-password',
        status: 'ACTIVE',
        roleAssignments: [
          {
            role: {
              name: 'user',
              permissions: [],
            },
          },
        ],
        permissions: [],
      };

      mockpostgres.account.findUnique.mockResolvedValue(mockAccount);
      jest.spyOn(passwordService, 'verify').mockResolvedValue(true);

      const result = await service.login(loginDto);

      expect(result).toHaveProperty('accessToken');
      expect(result).toHaveProperty('refreshToken');
      expect(mockPrismaMongo.loginHistory.create).toHaveBeenCalled();
    });

    it('should throw UnauthorizedException for invalid credentials', async () => {
      const loginDto = {
        email: 'test@example.com',
        password: 'WrongPassword',
      };

      mockpostgres.account.findUnique.mockResolvedValue({
        id: 'account-id',
        passwordHash: 'hashed-password',
        status: 'ACTIVE',
      });
      jest.spyOn(passwordService, 'verify').mockResolvedValue(false);

      await expect(service.login(loginDto)).rejects.toThrow(
        UnauthorizedException,
      );
    });
  });
});
