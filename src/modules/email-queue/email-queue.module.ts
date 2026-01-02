import { BullModule } from '@nestjs/bullmq';
import { Module } from '@nestjs/common';

@Module({
  imports: [
    BullModule.registerQueue({
      name: 'email-verification',
    }),
  ],
  exports: [BullModule],
})
export class EmailQueueModule {}
