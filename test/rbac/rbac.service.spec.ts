import { Test, TestingModule } from '@nestjs/testing';
import { RbacService } from '../../src/modules/auth/services/rbac.service';
import { PrismaPostgresService } from '../../src/prisma/postgres/prisma-postgres.service';
import { PrismaMongoService } from '../../src/prisma/mongo/prisma-mongo.service';
import { ConflictException, NotFoundException } from '@nestjs/common';

describe('RbacService', () => {
  let service: RbacService;
  let prismaPostgres: PrismaPostgresService;

  const mockPrismaPostgres = {
    role: {
      upsert: jest.fn(),
      findMany: jest.fn(),
      findUnique: jest.fn(),
      update: jest.fn(),
      delete: jest.fn(),
    },
    permission: {
      upsert: jest.fn(),
      findMany: jest.fn(),
      findUnique: jest.fn(),
    },
    rolePermission: {
      create: jest.fn(),
      findUnique: jest.fn(),
      delete: jest.fn(),
    },
    accountRole: {
      create: jest.fn(),
      findUnique: jest.fn(),
      delete: jest.fn(),
      count: jest.fn(),
    },
  };

  const mockPrismaMongo = {
    auditLog: {
      create: jest.fn(),
    },
  };

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      providers: [
        RbacService,
        {
          provide: PrismaPostgresService,
          useValue: mockPrismaPostgres,
        },
        {
          provide: PrismaMongoService,
          useValue: mockPrismaMongo,
        },
      ],
    }).compile();

    service = module.get<RbacService>(RbacService);
    prismaPostgres = module.get<PrismaPostgresService>(PrismaPostgresService);
  });

  describe('createRole', () => {
    it('should create a new role', async () => {
      const roleData = {
        name: 'test-role',
        displayName: 'Test Role',
        description: 'Test description',
      };

      mockPrismaPostgres.role.findUnique.mockResolvedValue(null);
      mockPrismaPostgres.role.upsert.mockResolvedValue({
        id: 'role-id',
        ...roleData,
      });

      const result = await service.createRole(roleData);

      expect(result).toHaveProperty('id');
      expect(result.name).toBe(roleData.name);
    });

    it('should throw ConflictException if role exists', async () => {
      mockPrismaPostgres.role.findUnique.mockResolvedValue({
        id: 'existing-id',
        name: 'test-role',
      });

      await expect(
        service.createRole({
          name: 'test-role',
          displayName: 'Test',
        }),
      ).rejects.toThrow(ConflictException);
    });
  });

  describe('hasPermission', () => {
    it('should return true if user has permission', async () => {
      const accountId = 'account-id';
      const resource = 'product';
      const action = 'read';

      jest.spyOn(service, 'getAccountPermissions').mockResolvedValue([
        {
          id: 'perm-id',
          resource,
          action,
          description: null,
          system: false,
          createdAt: new Date(),
        },
      ]);

      const result = await service.hasPermission(accountId, resource, action);

      expect(result).toBe(true);
    });

    it('should return false if user does not have permission', async () => {
      jest.spyOn(service, 'getAccountPermissions').mockResolvedValue([]);

      const result = await service.hasPermission(
        'account-id',
        'product',
        'delete',
      );

      expect(result).toBe(false);
    });
  });
});
