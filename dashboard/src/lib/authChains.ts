export const CHAIN_BACKENDS = {
  authn: [
    'built_in_database', 'jwt', 'http', 'redis', 'postgresql', 'mysql', 'mongodb', 'ldap', 'cinfo', 'grpc_plugin',
  ],
  authz: ['built_in_database', 'jwt_acl', 'http', 'postgresql', 'mysql', 'mongodb', 'ldap', 'grpc_plugin'],
} as const;

export type ChainKind = keyof typeof CHAIN_BACKENDS;
export type ChainBackend = (typeof CHAIN_BACKENDS)[ChainKind][number];

export function canonicalChainId(kind: ChainKind, backend: ChainBackend, pluginName: string): string | null {
  if (backend === 'grpc_plugin') {
    const name = pluginName.trim();
    return name ? `grpc_plugin:${name}` : null;
  }
  if (kind === 'authz' || backend === 'jwt' || backend === 'cinfo') return backend;
  return `password_based:${backend}`;
}
