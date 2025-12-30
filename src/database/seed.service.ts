import { Injectable } from '@nestjs/common';
// import * as argon2 from 'argon2';
import { Permission } from '@prisma/postgres';
import { PostgresService } from './postgres.service';

@Injectable()
export class SeedService {
  constructor(private readonly prisma: PostgresService) {}

  async run(): Promise<void> {
    console.log('🌱 Starting seed...');

    await this.seedPermissions();
    await this.seedRoles();
    await this.seedRolePermissions();
    // await this.seedAccounts();

    console.log('✅ Seed completed successfully!');
  }

  private async seedPermissions(): Promise<Permission[]> {
    console.log('📋 Creating permissions...');

    const permissions = [
      { resource: 'product', action: 'create', description: 'Create products' },
      { resource: 'product', action: 'read', description: 'View products' },
      { resource: 'product', action: 'update', description: 'Update products' },
      { resource: 'product', action: 'delete', description: 'Delete products' },

      { resource: 'user', action: 'create', description: 'Create users' },
      { resource: 'user', action: 'read', description: 'View users' },
      { resource: 'user', action: 'update', description: 'Update users' },
      { resource: 'user', action: 'delete', description: 'Delete users' },

      { resource: 'report', action: 'create', description: 'Create reports' },
      { resource: 'report', action: 'read', description: 'View reports' },
      { resource: 'report', action: 'export', description: 'Export reports' },

      {
        resource: 'admin',
        action: 'access',
        description: 'Access admin panel',
      },
      { resource: 'role', action: 'manage', description: 'Manage roles' },
      {
        resource: 'permission',
        action: 'manage',
        description: 'Manage permissions',
      },
    ];

    const result: Permission[] = [];

    for (const perm of permissions) {
      result.push(
        await this.prisma.permission.upsert({
          where: {
            resource_action: {
              resource: perm.resource,
              action: perm.action,
            },
          },
          update: {},
          create: perm,
        }),
      );
    }

    console.log(`✅ Created ${result.length} permissions`);
    return result;
  }

  private async seedRoles(): Promise<void> {
    console.log('👥 Creating roles...');

    await this.prisma.role.upsert({
      where: { name: 'owner' },
      update: {},
      create: {
        name: 'owner',
        displayName: 'Owner',
        description: 'Full system access',
        level: 100,
        system: true,
        active: true,
      },
    });

    await this.prisma.role.upsert({
      where: { name: 'admin' },
      update: {},
      create: {
        name: 'admin',
        displayName: 'Administrator',
        description: 'Administrative access',
        level: 90,
        system: true,
        active: true,
      },
    });

    await this.prisma.role.upsert({
      where: { name: 'moderator' },
      update: {},
      create: {
        name: 'moderator',
        displayName: 'Moderator',
        description: 'Content moderation access',
        level: 50,
        system: true,
        active: true,
      },
    });

    await this.prisma.role.upsert({
      where: { name: 'user' },
      update: {},
      create: {
        name: 'user',
        displayName: 'User',
        description: 'Standard user access',
        level: 10,
        system: true,
        active: true,
      },
    });

    console.log('✅ Roles created');
  }

  private async seedRolePermissions() {
    console.log('🔗 Assigning permissions to roles...');

    const userRole = await this.prisma.role.findUnique({
      where: { name: 'user' },
    });

    const adminRole = await this.prisma.role.findUnique({
      where: { name: 'admin' },
    });

    const ownerRole = await this.prisma.role.findUnique({
      where: { name: 'owner' },
    });

    if (!userRole || !adminRole || !ownerRole) {
      throw new Error('Roles not seeded');
    }

    const permissions = await this.prisma.permission.findMany();

    const userPermissions = permissions.filter(
      (p) =>
        p.action === 'read' &&
        ['product', 'report', 'user'].includes(p.resource),
    );

    // USER
    for (const perm of userPermissions) {
      await this.prisma.rolePermission.upsert({
        where: {
          roleId_permissionId: {
            roleId: userRole.id,
            permissionId: perm.id,
          },
        },
        update: {},
        create: {
          roleId: userRole.id,
          permissionId: perm.id,
        },
      });
    }

    // ADMIN + OWNER = full permissiob
    for (const role of [adminRole, ownerRole]) {
      for (const perm of permissions) {
        await this.prisma.rolePermission.upsert({
          where: {
            roleId_permissionId: {
              roleId: role.id,
              permissionId: perm.id,
            },
          },
          update: {},
          create: {
            roleId: role.id,
            permissionId: perm.id,
          },
        });
      }
    }

    console.log('✅ Role permissions assigned');
  }

  //   private async seedAccounts(): Promise<void> {
  //     console.log('👤 Creating demo accounts...');

  //     const ownerPassword = await argon2.hash('Owner123!@#');

  //     const owner = await this.prisma.account.upsert({
  //       where: { email: 'owner@example.com' },
  //       update: {},
  //       create: {
  //         email: 'owner@example.com',
  //         passwordHash: ownerPassword,
  //         emailVerified: true,
  //         emailVerifiedAt: new Date(),
  //         status: 'ACTIVE',
  //       },
  //     });

  //     await this.prisma.administrator.upsert({
  //       where: { email: owner.email },
  //       update: {},
  //       create: {
  //         email: owner.email,
  //         displayName: 'System Owner',
  //         role: 'OWNER',
  //         active: true,
  //         account: { connect: { id: owner.id } },
  //       },
  //     });

  //     console.log('✅ Demo accounts created');
  //   }
}
