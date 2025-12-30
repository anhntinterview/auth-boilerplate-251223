import {
  Body,
  Controller,
  Delete,
  Get,
  Param,
  Post,
  Put,
  UseGuards,
} from '@nestjs/common';
import { ApiBearerAuth, ApiOperation, ApiTags } from '@nestjs/swagger';
import { JwtAuthGuard } from '../guards/jwt-auth.guard';
import { RolesGuard } from '../guards/roles.guard';
import { PermissionWithSource, RbacService } from '../services/rbac.service';
import { CreatePermissionDto, CreateRoleDto, UpdateRoleDto } from '../dto';
import { Roles } from '../decorators/roles.decorator';

@ApiTags('RBAC Management')
@Controller('rbac')
@UseGuards(JwtAuthGuard, RolesGuard)
@ApiBearerAuth()
export class RbacController {
  constructor(private readonly rbacService: RbacService) {}

  // Roles
  @Post('roles')
  @Roles('admin', 'owner')
  @ApiOperation({ summary: 'Create new role' })
  async createRole(@Body() dto: CreateRoleDto) {
    return this.rbacService.createRole(dto);
  }

  @Get('roles')
  @ApiOperation({ summary: 'Get all roles' })
  async getRoles() {
    return this.rbacService.getRoles(false);
  }

  @Put('roles/:id')
  @Roles('admin', 'owner')
  @ApiOperation({ summary: 'Update role' })
  async updateRole(@Param('id') id: string, @Body() dto: UpdateRoleDto) {
    return this.rbacService.updateRole(id, dto);
  }

  @Delete('roles/:id')
  @Roles('owner')
  @ApiOperation({ summary: 'Delete role' })
  async deleteRole(@Param('id') id: string) {
    return this.rbacService.deleteRole(id);
  }

  // Permissions
  @Post('permissions')
  @Roles('admin', 'owner')
  @ApiOperation({ summary: 'Create new permission' })
  async createPermission(@Body() dto: CreatePermissionDto) {
    return this.rbacService.createPermission(dto);
  }

  @Get('permissions')
  @ApiOperation({ summary: 'Get all permissions' })
  async getPermissions() {
    return this.rbacService.getPermissions();
  }

  // Role-Permission Assignment
  @Post('roles/:roleId/permissions/:permissionId')
  @Roles('admin', 'owner')
  @ApiOperation({ summary: 'Assign permission to role' })
  async assignPermissionToRole(
    @Param('roleId') roleId: string,
    @Param('permissionId') permissionId: string,
  ) {
    return this.rbacService.assignPermissionToRole(roleId, permissionId);
  }

  @Delete('roles/:roleId/permissions/:permissionId')
  @Roles('admin', 'owner')
  @ApiOperation({ summary: 'Remove permission from role' })
  async removePermissionFromRole(
    @Param('roleId') roleId: string,
    @Param('permissionId') permissionId: string,
  ) {
    return this.rbacService.removePermissionFromRole(roleId, permissionId);
  }

  // Account-Role Assignment
  @Post('accounts/:accountId/roles/:roleId')
  @Roles('admin', 'owner')
  @ApiOperation({ summary: 'Assign role to account' })
  async assignRoleToAccount(
    @Param('accountId') accountId: string,
    @Param('roleId') roleId: string,
  ) {
    return this.rbacService.assignRoleToAccount(accountId, roleId);
  }

  @Delete('accounts/:accountId/roles/:roleId')
  @Roles('admin', 'owner')
  @ApiOperation({ summary: 'Remove role from account' })
  async removeRoleFromAccount(
    @Param('accountId') accountId: string,
    @Param('roleId') roleId: string,
  ) {
    return this.rbacService.removeRoleFromAccount(accountId, roleId);
  }

  @Get('accounts/:accountId/permissions')
  @ApiOperation({ summary: 'Get account permissions' })
  async getAccountPermissions(
    @Param('accountId') accountId: string,
  ): Promise<PermissionWithSource[]> {
    return this.rbacService.getAccountPermissions(accountId);
  }
}
