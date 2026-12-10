// time/PanelTimeZone.tsx — distributes the panel timezone (panel_timezone
// setting) to every component that renders a date. The admin SPA reads it
// from GET /api/panel-config; the portal gets it from its server bootstrap.
import { createContext, useContext, useMemo } from 'react';
import type { ReactNode } from 'react';
import { useQuery } from '@tanstack/react-query';

import { get } from '@/api/http';
import { keys } from '@/api/queryKeys';
import { DEFAULT_TIME_ZONE, formatClock, formatDateTime, safeTimeZone } from '@/utils/datetime';

const PanelTimeZoneContext = createContext<string>(DEFAULT_TIME_ZONE);

export function PanelTimeZoneProvider({ timeZone, children }: { timeZone: string; children: ReactNode }) {
  return (
    <PanelTimeZoneContext.Provider value={safeTimeZone(timeZone)}>{children}</PanelTimeZoneContext.Provider>
  );
}

interface PanelConfig {
  timezone: string;
}

// Admin SPA: loads the zone once (and again after Settings invalidates the
// key). Until it arrives, dates render in UTC.
export function AdminTimeZoneProvider({ children }: { children: ReactNode }) {
  const { data } = useQuery({
    queryKey: keys.panelConfig(),
    queryFn: () => get<PanelConfig>('/api/panel-config'),
    staleTime: 5 * 60_000,
  });
  return <PanelTimeZoneProvider timeZone={data?.timezone ?? DEFAULT_TIME_ZONE}>{children}</PanelTimeZoneProvider>;
}

export function usePanelTimeZone(): string {
  return useContext(PanelTimeZoneContext);
}

/** Formatters bound to the panel timezone. Inputs are Unix seconds. */
export function useDateTime() {
  const timeZone = usePanelTimeZone();
  return useMemo(
    () => ({
      timeZone,
      dateTime: (epochSeconds: number) => formatDateTime(epochSeconds, timeZone),
      clock: (epochSeconds: number, withSeconds = false) => formatClock(epochSeconds, timeZone, withSeconds),
    }),
    [timeZone],
  );
}
