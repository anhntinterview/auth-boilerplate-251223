import { MongoService } from './mongo.service';
import { Logger } from '@nestjs/common';

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export interface MongoCommandError extends Error {
  code?: number;
}

export async function ensureMongoIndexes(
  mongo: MongoService,
  options?: {
    retries?: number;
    delayMs?: number;
  },
): Promise<void> {
  const logger = new Logger('MongoIndexes');

  const retries = options?.retries ?? 10;
  const delayMs = options?.delayMs ?? 2000;

  for (let attempt = 1; attempt <= retries; attempt++) {
    try {
      logger.log(`Ensuring MongoDB indexes (attempt ${attempt}/${retries})`);

      await mongo.$runCommandRaw({
        createIndexes: 'ProductMetadata',
        indexes: [
          {
            key: {
              'attributes.name': 'text',
              'attributes.description': 'text',
              category: 'text',
              tags: 'text',
            },
            name: 'product_text_search',
          },
        ],
      });

      logger.log('✅ MongoDB text indexes ensured successfully');
      return;
    } catch (err: unknown) {
      if (!(err instanceof Error)) {
        throw err;
      }

      const error = err as MongoCommandError;

      // Index already exists
      if (error.code === 85 || error.message.includes('already exists')) {
        logger.log('ℹ️ MongoDB text indexes already exist');
        return;
      }

      logger.warn(
        `MongoDB not ready (attempt ${attempt}/${retries}): ${error.message}`,
      );

      if (attempt === retries) {
        logger.error(
          '❌ Failed to ensure MongoDB indexes after all retries',
          error,
        );
        throw error;
      }

      await sleep(delayMs);
    }
  }
}
