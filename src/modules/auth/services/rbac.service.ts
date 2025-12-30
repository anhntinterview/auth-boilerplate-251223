import { MongoService } from '@/database/mongo.service';
import { PostgresService } from '@/database/postgres.service';
import {
  BadRequestException,
  ConflictException,
  Injectable,
  NotFoundException,
  UnauthorizedException,
} from '@nestjs/common';
import {
  CreatePermissionDto,
  CreateRoleDto,
  PermissionCheckDto,
  UpdateRoleDto,
} from '../dto';

// ========== TYPES ==========
export interface PermissionWithSource {
  id: string;
  resource: string;
  action: string;
  description: string | null;
  system: boolean;
  createdAt: Date;
  source: 'role' | 'direct';
  roleName?: string;
  expiresAt?: Date | null;
}

@Injectable()
export class RbacService {
  constructor(
    private readonly postgres: PostgresService,
    private readonly mongo: MongoService,
  ) {}

  // ========== ROLES ==========
  async createRole(data: CreateRoleDto) {
    const existing = await this.postgres.role.findUnique({
      where: { name: data.name },
    });

    if (existing) {
      throw new ConflictException('Role with this name already exists');
    }

    const role = await this.postgres.role.create({
      data: {
        name: data.name,
        displayName: data.displayName,
        description: data.description,
        level: data.level || 0,
      },
    });

    await this.mongo.auditLog.create({
      data: {
        action: 'CREATE_ROLE',
        resource: 'role',
        resourceId: role.id,
        metadata: { roleName: role.name },
      },
    });

    return role;
  }

  async getRoles(includePermissions = false) {
    return this.postgres.role.findMany({
      where: { active: true },
      include: includePermissions
        ? { permissions: { include: { permission: true } } }
        : undefined,
      orderBy: { level: 'asc' },
    });
  }

  async getRole(id: string) {
    const role = await this.postgres.role.findUnique({
      where: { id },
      include: {
        permissions: {
          include: {
            permission: true,
          },
        },
      },
    });

    if (!role) {
      throw new NotFoundException('Role not found');
    }

    return role;
  }

  async updateRole(id: string, data: UpdateRoleDto) {
    const role = await this.getRole(id);

    if (role.system) {
      throw new BadRequestException('Can not modify system role');
    }

    const updated = await this.postgres.role.update({
      where: { id },
      data,
    });

    await this.mongo.auditLog.create({
      data: {
        action: 'UPDATE_ROLE',
        resource: 'role',
        resourceId: id,
        before: role,
        after: updated,
      },
    });

    return updated;
  }

  async deleteRole(id: string) {
    const role = await this.getRole(id);

    if (role.system) {
      throw new BadRequestException('Can not delete system role');
    }

    // Check uf role is assigned to any accounts
    const assignedCount = await this.postgres.accountRole.count({
      where: { roleId: id },
    });

    if (assignedCount > 0) {
      throw new BadRequestException(
        `Cannot delete role that is assigned to ${assignedCount} account(s)`,
      );
    }

    await this.postgres.role.delete({
      where: { id },
    });

    await this.mongo.auditLog.create({
      data: {
        action: 'DELETE_ROLE',
        resource: 'role',
        resourceId: id,
        metadata: { roleName: role.name },
      },
    });

    return { message: 'Role deleted successfullt' };
  }

  // ========== PERMISSIONS ==========
  async createPermission(data: CreatePermissionDto) {
    const existing = await this.postgres.permission.findUnique({
      where: {
        resource_action: {
          resource: data.resource,
          action: data.action,
        },
      },
    });

    if (existing) {
      throw new ConflictException('Permision already exist');
    }

    const permission = await this.postgres.permission.create({
      data: {
        resource: data.resource,
        action: data.action,
        description: data.description,
      },
    });

    await this.mongo.auditLog.create({
      data: {
        action: 'CREATE_PERMISSION',
        resource: 'permission',
        resourceId: permission.id,
        metadata: {
          resource: data.resource,
          action: data.action,
        },
      },
    });

    return permission;
  }

  async getPermissions() {
    return this.postgres.permission.findMany({
      orderBy: [{ resource: 'asc' }, { action: 'asc' }],
    });
  }

  async getPermissionsByResource(resource: string) {
    return this.postgres.permission.findMany({
      where: { resource },
      orderBy: { action: 'asc' },
    });
  }

  // ========== ROLE-PERMISSION ASSIGNMENT ==========
  async assignPermissionToRole(roleId: string, permissionId: string) {
    const role = await this.getRole(roleId);

    if (role.system) {
      throw new BadRequestException('Cannot modify system role');
    }

    const permission = await this.postgres.permission.findUnique({
      where: { id: permissionId },
    });

    if (!permission) {
      throw new NotFoundException('Permission not found');
    }

    const existing = await this.postgres.rolePermission.findUnique({
      where: {
        roleId_permissionId: {
          roleId,
          permissionId,
        },
      },
    });

    if (existing) {
      throw new ConflictException('Permission already assigned to role');
    }

    const assignment = await this.postgres.rolePermission.create({
      data: {
        roleId,
        permissionId,
      },
    });

    await this.mongo.auditLog.create({
      data: {
        action: 'ASSIGN_PERMISSION_TO_ROLE',
        resource: 'role_permission',
        resourceId: assignment.id,
        metadata: {
          roleId,
          roleName: role.name,
          permissionId,
          permission: `${permission.resource}:${permission.action}`,
        },
      },
    });

    return assignment;
  }

  async removePermissionFromRole(roleId: string, permissionId: string) {
    const role = await this.getRole(roleId);

    if (role.system) {
      throw new BadRequestException('Cannot modify system role');
    }

    const assignment = await this.postgres.rolePermission.findUnique({
      where: {
        roleId_permissionId: {
          roleId,
          permissionId,
        },
      },
    });

    if (!assignment) {
      throw new NotFoundException('Permission not assigned to role');
    }

    await this.postgres.rolePermission.delete({
      where: {
        roleId_permissionId: {
          roleId,
          permissionId,
        },
      },
    });

    await this.mongo.auditLog.create({
      data: {
        action: 'REMOVE_PERMISSION_FROM_ROLE',
        resource: 'role_permission',
        resourceId: assignment.id,
        metadata: { roleId, permissionId },
      },
    });

    return { message: 'Permission removed from role' };
  }

  // ========== ACCOUNT-ROLE ASSIGNMENT ==========
  async assignRoleToAccount(
    accountId: string,
    roleId: string,
    grantedBy?: string,
  ) {
    const account = await this.postgres.account.findUnique({
      where: { id: accountId },
    });

    if (!account) {
      throw new NotFoundException('Account not found');
    }

    const role = await this.getRole(roleId);

    const existing = await this.postgres.accountRole.findUnique({
      where: {
        accountId_roleId: {
          accountId,
          roleId,
        },
      },
    });

    if (existing) {
      throw new ConflictException('Role already assigned to account');
    }

    const assignment = await this.postgres.accountRole.create({
      data: {
        accountId,
        roleId,
        grantedBy,
      },
    });

    await this.mongo.auditLog.create({
      data: {
        accountId: grantedBy,
        action: 'ASSIGN_ROLE_TO_ACCOUNT',
        resource: 'account_role',
        resourceId: assignment.id,
        metadata: {
          targetAccountId: accountId,
          roleId,
          roleName: role.name,
        },
      },
    });

    return assignment;
  }

  async removeRoleFromAccount(accountId: string, roleId: string) {
    const assignment = await this.postgres.accountRole.findUnique({
      where: {
        accountId_roleId: {
          accountId,
          roleId,
        },
      },
    });

    if (!assignment) {
      throw new NotFoundException('Role not assigned to account');
    }

    await this.postgres.accountRole.delete({
      where: {
        accountId_roleId: {
          accountId,
          roleId,
        },
      },
    });

    await this.mongo.auditLog.create({
      data: {
        action: 'REMOVE_ROLE_FROM_ACCOUNT',
        resource: 'account_role',
        resourceId: assignment.id,
        metadata: { accountId, roleId },
      },
    });

    return { message: 'Role removed from account' };
  }

  // ========== DIRECT PERMISSION ASSIGNMENT ==========
  async assignPermissionToAccount(
    accountId: string,
    permissionId: string,
    grantedBy?: string,
    expiresAt?: Date,
  ) {
    const account = await this.postgres.account.findUnique({
      where: { id: accountId },
    });

    if (!account) {
      throw new NotFoundException('Account not found');
    }

    const permission = await this.postgres.permission.findUnique({
      where: { id: permissionId },
    });

    if (!permission) {
      throw new NotFoundException('Permission not found');
    }

    const existing = await this.postgres.accountPermission.findUnique({
      where: {
        accountId_permissionId: {
          accountId,
          permissionId,
        },
      },
    });

    if (existing) {
      throw new ConflictException('Permission already assigned to account');
    }

    const assignment = await this.postgres.accountPermission.create({
      data: {
        accountId,
        permissionId,
        grantedBy,
        expiresAt,
      },
    });

    await this.mongo.auditLog.create({
      data: {
        accountId: grantedBy,
        action: 'ASSIGN_PERMISSION_TO_ACCOUNT',
        resource: 'account_permission',
        resourceId: assignment.id,
        metadata: {
          targetAccountId: accountId,
          permissionId,
          permission: `${permission.resource}:${permission.action}`,
          expiresAt,
        },
      },
    });

    return assignment;
  }

  // ========== QUERY HELPERS ==========
  /**
   * GET ALL permissions of user
   * From roles (indirectly)
   * From direct assignments (directly)
   * @param accountId
   * @returns
   */
  async getAccountPermissions(accountId: string) {
    const account = await this.postgres.account.findUnique({
      where: { id: accountId },
      include: {
        roleAssignments: {
          include: {
            role: {
              include: {
                permissions: {
                  include: {
                    permission: true,
                  },
                },
              },
            },
          },
        },
        permissions: {
          include: {
            permission: true,
          },
        },
      },
    });

    if (!account) {
      throw new NotFoundException('Account not found');
    }

    const permissions = new Map<string, PermissionWithSource>();

    // From roles
    account.roleAssignments.forEach((ar) => {
      ar.role.permissions.forEach((rp) => {
        const key = `${rp.permission.resource}:${rp.permission.action}`;
        if (!permissions.has(key)) {
          permissions.set(key, {
            ...rp.permission,
            source: 'role',
            roleName: ar.role.name,
          });
        }
      });
    });

    // Direct permissions
    account.permissions.forEach((ap) => {
      const key = `${ap.permission.resource}:${ap.permission.action}`;
      permissions.set(key, {
        ...ap.permission,
        source: 'direct',
        expiresAt: ap.expiresAt,
      });
    });

    return Array.from(permissions.values());
  }

  /**
   * hasPermission() - Check user has specific permission?
   * EG: User has product:delete?
   * @param accountId
   * @param resource
   * @param action
   * @returns
   */
  async hasPermission(
    accountId: string,
    resource: string,
    action: string,
  ): Promise<boolean> {
    const permissions = await this.getAccountPermissions(accountId);

    return permissions.some(
      (p) => p.resource === resource && p.action === action,
    );
  }

  /**
   * hasRole() - Check user has role
   * EG: Is User admin?
   */
  async hasRole(accountId: string, roleName: string): Promise<boolean> {
    const assignment = await this.postgres.accountRole.findFirst({
      where: {
        accountId,
        role: {
          name: roleName,
        },
      },
    });
    return !!assignment;
  }

  async adminOnly(accountId: string) {
    const account = await this.postgres.account.findUnique({
      where: { id: accountId },
      include: { administrator: true },
    });

    if (!account?.administrator || !account.administrator.active) {
      throw new UnauthorizedException('Admin access required');
    }

    return true;
  }

  async permissionCheck(dto: PermissionCheckDto) {
    const hasPermission = await this.hasPermission(
      dto.accountId,
      dto.resource,
      dto.action,
    );

    if (!hasPermission) {
      throw new UnauthorizedException(
        `Permission denined: ${dto.resource}:${dto.action}`,
      );
    }

    return true;
  }
}
