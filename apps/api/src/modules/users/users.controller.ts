/**
 * @module UsersController
 * Thuật toán: Điều phối API vòng đời người dùng theo quyền nguyên tử (`@RequirePermission`),
 * bảo vệ CSRF trên mọi thao tác thay đổi trạng thái và kiểm chứng lược đồ đầu vào bằng Zod.
 */
import {
  Body,
  Controller,
  Get,
  Param,
  Patch,
  Post,
  Put,
  Query,
  Req,
  UnauthorizedException,
} from '@nestjs/common';
import type { FastifyRequest } from 'fastify';
import { z } from 'zod';
import { randomUUID } from 'node:crypto';
import { PositiveBigIntSchema } from '@sda/contracts';
import { CsrfService } from '../auth/csrf.service.js';
import type { AuthPrincipal, RequestContext } from '../auth/auth.types.js';
import {
  AllowAuthenticatedSelf,
  RequireAnyPermission,
  RequirePermission,
} from '../rbac/require-permission.js';
import { UsersService } from './users.service.js';

// CONFLICT-RESOLVED: Chuẩn hóa định danh số nguyên 64-bit dương có trần PostgreSQL BIGINT (HIGH-12)
const IdSchema = PositiveBigIntSchema;
const VersionSchema = z.object({ expectedVersion: z.number().int().min(0) }).strict();
const CreateSchema = z
  .object({
    username: z
      .string()
      .trim()
      .min(3)
      .max(80)
      .regex(/^[a-zA-Z0-9._-]+$/u),
    email: z.string().email().max(255),
    fullName: z.string().trim().min(1).max(150),
    employeeCode: z.string().trim().min(1).max(50).nullable().optional(),
    departmentId: PositiveBigIntSchema,
    clearanceOptionId: PositiveBigIntSchema.nullable().optional(),
    password: z.string().min(15).max(128),
  })
  .strict();
const UpdateSchema = z
  .object({
    expectedVersion: z.number().int().min(0),
    email: z.string().email().max(255).optional(),
    fullName: z.string().trim().min(1).max(150).optional(),
    employeeCode: z.string().trim().min(1).max(50).nullable().optional(),
    departmentId: PositiveBigIntSchema.optional(),
    clearanceOptionId: PositiveBigIntSchema.nullable().optional(),
  })
  .strict();
const UpdateClearanceSchema = z
  .object({
    expectedVersion: z.number().int().min(0),
    clearanceOptionId: PositiveBigIntSchema.nullable(),
  })
  .strict();
const emptyQueryToUndefined = (val: unknown) =>
  typeof val === 'string' && val.trim() === '' ? undefined : val;
const ListUsersQuerySchema = z
  .object({
    page: z.preprocess(emptyQueryToUndefined, z.coerce.number().int().min(1).optional()),
    pageSize: z.preprocess(
      emptyQueryToUndefined,
      z.coerce.number().int().min(1).max(200).optional(),
    ),
    search: z.preprocess(emptyQueryToUndefined, z.string().trim().max(120).optional()),
    status: z.preprocess(
      emptyQueryToUndefined,
      z.enum(['ACTIVE', 'LOCKED', 'DISABLED', 'PENDING']).optional(),
    ),
    action: z.preprocess(
      emptyQueryToUndefined,
      z.enum(['DISABLE', 'LOCK', 'UNLOCK', 'REACTIVATE']).optional(),
    ),
    sortField: z.preprocess(
      emptyQueryToUndefined,
      z.enum(['status', 'department', 'clearance', 'action', 'fullName', 'email']).optional(),
    ),
    sortDir: z.preprocess(emptyQueryToUndefined, z.enum(['asc', 'desc']).optional()),
    departmentId: z.preprocess(
      emptyQueryToUndefined,
      z.union([z.literal('UNASSIGNED'), PositiveBigIntSchema]).optional(),
    ),
  })
  .strict();
const LookupUsersQuerySchema = z
  .object({
    capability: z.preprocess(emptyQueryToUndefined, z.enum(['DOCUMENT_MANAGE']).optional()),
  })
  .strict();

@Controller('users')
export class UsersController {
  constructor(
    private readonly users: UsersService,
    private readonly csrf: CsrfService,
  ) {}

  @Get('me')
  @AllowAuthenticatedSelf()
  me(@Req() request: FastifyRequest) {
    return this.users.currentUser(this.principal(request));
  }

  @Get('lookup')
  @RequireAnyPermission([
    { resource: 'ACCESS_GRANT', action: 'CREATE' },
    { resource: 'DOCUMENT', action: 'MANAGE' },
    { resource: 'USER', action: 'MANAGE' },
  ])
  lookup(@Req() request: FastifyRequest, @Query() query?: unknown) {
    const parsedQuery = query !== undefined ? LookupUsersQuerySchema.parse(query) : undefined;
    return this.users.lookup(this.principal(request), parsedQuery?.capability);
  }

  @Get('clearance-options')
  @RequirePermission('USER', 'MANAGE')
  clearanceOptions() {
    return this.users.clearanceOptions();
  }

  @Get()
  @RequirePermission('USER', 'MANAGE')
  list(@Req() request: FastifyRequest, @Query() query?: unknown) {
    const parsedQuery = query !== undefined ? ListUsersQuerySchema.parse(query) : undefined;
    return this.users.list(this.principal(request), parsedQuery);
  }

  @Get(':id')
  @RequirePermission('USER', 'MANAGE')
  get(@Param('id') id: string, @Req() request: FastifyRequest) {
    return this.users.get(this.principal(request), IdSchema.parse(id));
  }

  @Post()
  @RequirePermission('USER', 'MANAGE')
  create(@Body() body: unknown, @Req() request: FastifyRequest) {
    this.csrf.assertRequest(request);
    return this.users.create(
      this.principal(request),
      CreateSchema.parse(body),
      this.context(request),
    );
  }

  @Patch(':id')
  @RequirePermission('USER', 'MANAGE')
  update(@Param('id') id: string, @Body() body: unknown, @Req() request: FastifyRequest) {
    this.csrf.assertRequest(request);
    return this.users.update(
      this.principal(request),
      IdSchema.parse(id),
      UpdateSchema.parse(body),
      this.context(request),
    );
  }

  @Put(':id/clearance')
  @RequirePermission('USER', 'MANAGE')
  updateClearance(@Param('id') id: string, @Body() body: unknown, @Req() request: FastifyRequest) {
    this.csrf.assertRequest(request);
    return this.users.updateClearance(
      this.principal(request),
      IdSchema.parse(id),
      UpdateClearanceSchema.parse(body),
      this.context(request),
    );
  }

  @Post(':id/lock')
  @RequirePermission('USER', 'MANAGE')
  lock(@Param('id') id: string, @Body() body: unknown, @Req() request: FastifyRequest) {
    this.csrf.assertRequest(request);
    return this.users.lock(
      this.principal(request),
      IdSchema.parse(id),
      VersionSchema.parse(body).expectedVersion,
      this.context(request),
    );
  }

  @Post(':id/unlock')
  @RequirePermission('USER', 'MANAGE')
  unlock(@Param('id') id: string, @Body() body: unknown, @Req() request: FastifyRequest) {
    this.csrf.assertRequest(request);
    return this.users.unlock(
      this.principal(request),
      IdSchema.parse(id),
      VersionSchema.parse(body).expectedVersion,
      this.context(request),
    );
  }

  @Post(':id/reactivate')
  @RequirePermission('USER', 'MANAGE')
  reactivate(@Param('id') id: string, @Body() body: unknown, @Req() request: FastifyRequest) {
    this.csrf.assertRequest(request);
    return this.users.reactivate(
      this.principal(request),
      IdSchema.parse(id),
      VersionSchema.parse(body).expectedVersion,
      this.context(request),
    );
  }

  @Post(':id/disable')
  @RequirePermission('USER', 'MANAGE')
  disable(@Param('id') id: string, @Body() body: unknown, @Req() request: FastifyRequest) {
    this.csrf.assertRequest(request);
    return this.users.disable(
      this.principal(request),
      IdSchema.parse(id),
      VersionSchema.parse(body).expectedVersion,
      this.context(request),
    );
  }

  private principal(request: FastifyRequest): AuthPrincipal {
    if (!request.auth) throw new UnauthorizedException('Authentication required.');
    return request.auth;
  }

  private context(request: FastifyRequest): RequestContext {
    return {
      ip: request.ip,
      ...(request.headers['user-agent'] ? { userAgent: request.headers['user-agent'] } : {}),
      correlationId: request.correlationId ?? randomUUID(),
    };
  }
}
