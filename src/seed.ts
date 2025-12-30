import { NestFactory } from '@nestjs/core';
import { DatabaseModule } from '@/database/database.module';
import { SeedService } from '@/database/seed.service';

async function bootstrap() {
  const app = await NestFactory.createApplicationContext(DatabaseModule);

  const seeder = app.get(SeedService);
  await seeder.run();

  await app.close();
}

bootstrap().catch((err) => {
  console.error('❌ Seed failed', err);
  process.exit(1);
});
