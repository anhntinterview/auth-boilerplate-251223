import { NestFactory } from '@nestjs/core';
import { AppModule } from './app.module';
import { Logger } from '@nestjs/common';
import { PostgresService } from '@/database/postgres.service';
import { MongoService } from '@/database/mongo.service';
import {
  ensureMongoIndexes,
  MongoCommandError,
} from '@/database/mongo-indexes';
import helmet from 'helmet';
import cookieParser from 'cookie-parser';
import { JwtAuthGuard } from './modules/auth/guards/jwt-auth.guard';
import { RolesGuard } from './modules/auth/guards/roles.guard';
import { PermissionGuard } from './modules/auth/guards/permissions.guard';
import { SwaggerModule, DocumentBuilder } from '@nestjs/swagger';
import type { Response } from 'express';

async function bootstrap() {
  const logger = new Logger('Bootstrap');

  const nodeEnv = process.env.NODE_ENV || 'local';
  const port = process.env.NEST_PORT || 3002;

  // Create the Nest application
  const app = await NestFactory.create(AppModule, {
    cors: nodeEnv === 'local', // enable CORS only for local development
  });

  app.use(helmet());

  // if (nodeEnv === 'production') {
  //   app.setGlobalPrefix('api');
  // }
  app.setGlobalPrefix('api');

  app.enableCors({
    origin: process.env.FRONTEND_URL || 'http://localhost:3000',
    credentials: true, // IMPORTANT for cookies
    methods: ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization'],
  });
  app.use(cookieParser());

  // grateful shutdown for Prisma connections
  const postgresService = app.get(PostgresService);
  const mongoService = app.get(MongoService);
  await ensureMongoIndexes(app.get(MongoService)).catch((err) => {
    const error = err as MongoCommandError;
    // Do not crash app if index fail (recommandate for DEV)
    console.error('Mongo index initialization skipped:', error.message);
  });

  app.enableShutdownHooks();

  process.on('beforeExit', () => {
    postgresService
      .$disconnect()
      .then(() => mongoService.$disconnect())
      .catch((err) => console.error('Error during shutdown', err));
  });

  app.useGlobalGuards(
    app.get(JwtAuthGuard),
    app.get(RolesGuard),
    app.get(PermissionGuard),
  );

  const config = new DocumentBuilder()
    .setTitle('Auth & RBAC API')
    .setDescription('Enterprise Authentication Service')
    .setVersion('1.0.0')
    .addBearerAuth(
      {
        type: 'http',
        scheme: 'bearer',
        bearerFormat: 'JWT',
        in: 'header',
        name: 'Authorization',
      },
      'access-token',
    )
    .build();

  const document = SwaggerModule.createDocument(app, config);

  SwaggerModule.setup('api/swagger', app, document, {
    swaggerOptions: {
      persistAuthorization: true,
    },
  });

  // OpenAPI JSON (IMPORTANT)
  app.getHttpAdapter().get('/api-json', (req, res: Response) => {
    res.json(document);
  });

  await app.listen(port);

  logger.log(
    `🚀 Application is running in [${nodeEnv}] mode on: http://localhost:${port}`,
  );
}
bootstrap();
