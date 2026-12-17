// Queue consumer for pq-scan-queue (manifest: consumer pq-scan-consumer, function scan-worker,
// timeoutSeconds 900, memoryMB 1024). @forge/events v2+ delivers the pushed payload on event.body.

import { handleQueueEvent } from './service.js';
import { forgeDeps } from './deps.js';

export async function handler(event) {
  const body = (event && event.body) || {};
  // runScanJob records errors in pq:job:{repoId} and never throws, so the platform does not retry
  // a scan that failed for a reason a retry cannot fix (404, 401, too big).
  await handleQueueEvent(body, forgeDeps(), event && event.jobId);
}
