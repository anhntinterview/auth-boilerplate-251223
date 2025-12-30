import { Global, Module } from '@nestjs/common';
import { PostgresService } from './postgres.service';
import { MongoService } from './mongo.service';
import { SeedService } from './seed.service';

@Global()
@Module({
  providers: [PostgresService, MongoService, SeedService],
  exports: [PostgresService, MongoService, SeedService],
})
export class DatabaseModule {}
