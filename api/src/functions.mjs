import { app } from '@azure/functions';
import { createAuthService } from './auth.mjs';
import { createHttpHandlers } from './http.mjs';
import { createBlobStore } from './storage.mjs';

let handlers;
function runtime() {
  if (!handlers) {
    try {
      const store = createBlobStore({ blobUrl: process.env.ADMIN_AUTH_BLOB_URL });
      handlers = createHttpHandlers({
        authService: createAuthService({ store }),
        allowedOrigin: process.env.ADMIN_ALLOWED_ORIGIN,
      });
    } catch {
      handlers = createHttpHandlers();
    }
  }
  return handlers;
}

for (const [name, method] of [['login', 'POST'], ['session', 'GET'], ['logout', 'POST']]) {
  app.http(`admin-${name}`, {
    route: `admin/${name}`,
    methods: [method],
    authLevel: 'anonymous',
    handler: (request) => runtime()[name](request),
  });
}
