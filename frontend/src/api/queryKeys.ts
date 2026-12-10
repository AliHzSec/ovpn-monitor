// api/queryKeys.ts — single source of truth for React Query cache keys.
export const keys = {
  serverStats: () => ['serverStats'] as const,
  clients: (filter: string) => ['clients', filter] as const,
  client: (name: string) => ['client', name] as const,
  clientStats: (filter: string) => ['clientStats', filter] as const,
  panelConfig: () => ['panelConfig'] as const,
  settings: (section: string) => ['settings', section] as const,
  ipv6: (service: string) => ['ipv6', service] as const,
  serviceLogs: (service: string, lines: number, level: string) =>
    ['serviceLogs', service, lines, level] as const,
};
