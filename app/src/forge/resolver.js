// Forge resolver for the three UI Kit pages (project page, global page, admin page).
// Every function returns { ok, data } or { ok: false, error } (see safeHandlers in service.js).

import ResolverModule from '@forge/resolver';
import { createService, safeHandlers } from './service.js';
import { forgeDeps } from './deps.js';

// @forge/resolver is CommonJS. With "type": "module" the default import is the whole exports
// object, so take its .default when there is one.
const Resolver = ResolverModule.default ?? ResolverModule;
const resolver = new Resolver();
const handlers = safeHandlers(createService(forgeDeps()));
for (const [name, fn] of Object.entries(handlers)) {
  resolver.define(name, ({ payload, context }) => fn(payload, context));
}

export const handler = resolver.getDefinitions();
