import { Module } from '@nestjs/common';
import { ConfigModule, ConfigService } from '@nestjs/config';
import { AppController } from './app.controller';
import { AppService } from './app.service';
import { DatabaseModule } from './database/database.module';
import { createClient, RedisClientType } from 'redis';
import { AuthModule } from './modules/auth/auth.module';

@Module({
  imports: [
    ConfigModule.forRoot({ isGlobal: true }),
    DatabaseModule,
    AuthModule,
  ],
  controllers: [AppController],
  providers: [
    AppService,
    {
      provide: 'REDIS_CLIENT',
      inject: [ConfigService],
      useFactory: async (config: ConfigService): Promise<RedisClientType> => {
        const client: RedisClientType = createClient({
          socket: {
            host: config.get<string>('REDIS_HOST') || 'localhost',
            port: config.get<number>('REDIS_PORT') || 6380,
          },
        });

        client.on('error', (err) => {
          console.error('❌ Redis Client Error:', err);
        });

        client.on('connect', () => {
          console.log('🔗 Redis connecting...');
        });

        client.on('ready', () => {
          console.log('✅ Redis client ready');
        });

        await client.connect();
        console.log('✅ Redis client connected from AppModule');
        return client;
      },
    },
  ],
  exports: ['REDIS_CLIENT'],
})
export class AppModule {}
