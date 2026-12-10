import { useState } from 'react';
import { useQuery, keepPreviousData } from '@tanstack/react-query';
import { Segmented } from 'antd';

import { get } from '@/api/http';
import type { Client } from '@/models/types';
import ClientAvatar from '@/components/ui/ClientAvatar';
import CopyText from '@/components/ui/CopyText';
import PageStatus from '@/components/ui/PageStatus';
import { PanelTimeZoneProvider } from '@/time/PanelTimeZone';
import { DEFAULT_TIME_ZONE, formatDateTime } from '@/utils/datetime';
import { formatBytes } from '@/utils/format';

import './PortalPage.css';

// Bootstrap data the Go server injects into portal.html as
// window.OVPN_PORTAL before this bundle runs (it replaces the old template's
// server-rendered {{.CommonName}} etc.). Everything falls back to empty
// strings / false so the page still renders when the global is absent (dev
// server, direct file access).
export interface PortalBootstrap {
  common_name: string;
  vpn_address: string;
  online: boolean;
  connected_since: number; // Unix seconds, 0 = never
  last_seen: number; // Unix seconds, 0 = never
  timezone: string; // panel timezone (IANA) every date is rendered in
}

declare global {
  interface Window {
    OVPN_PORTAL?: Partial<PortalBootstrap>;
  }
}

export function readPortalBootstrap(): PortalBootstrap {
  const raw = typeof window !== 'undefined' ? window.OVPN_PORTAL : undefined;
  return {
    common_name: raw?.common_name ?? '',
    vpn_address: raw?.vpn_address ?? '',
    online: raw?.online ?? false,
    connected_since: typeof raw?.connected_since === 'number' ? raw.connected_since : 0,
    last_seen: typeof raw?.last_seen === 'number' ? raw.last_seen : 0,
    timezone: raw?.timezone || DEFAULT_TIME_ZONE,
  };
}

// GET /api/client-stats?filter=… returns the traffic fields of Client. The
// endpoint is IP-gated (VPN subnet), not session-gated, so no 401 redirect
// applies here; failures just render '—' like the old portal did.
type ClientStats = Pick<
  Client,
  | 'total_traffic'
  | 'total_traffic_readable'
  | 'bytes_received'
  | 'bytes_received_readable'
  | 'bytes_sent'
  | 'bytes_sent_readable'
>;

const FILTERS = [
  { value: 'today', label: 'Today' },
  { value: 'week', label: '7 days' },
  { value: 'month', label: '30 days' },
  { value: 'all', label: 'All time' },
] as const;

type FilterValue = (typeof FILTERS)[number]['value'];

const EMPTY = '—';

function statText(readable: string, raw: number): string {
  return readable || formatBytes(raw || 0);
}

interface StatRowProps {
  dotColor: string;
  label: string;
  value: string;
  valueClass: string;
}

function StatRow({ dotColor, label, value, valueClass }: StatRowProps) {
  return (
    <div className="portal-stat-row">
      <div className="portal-stat-row-label">
        <span className="portal-dot" style={{ background: dotColor }} />
        {label}
      </div>
      <div className={`portal-stat-row-value ${valueClass}`}>{value}</div>
    </div>
  );
}

export function PortalPage() {
  const [portal] = useState<PortalBootstrap>(readPortalBootstrap);
  const [filter, setFilter] = useState<FilterValue>('today');

  // Usage card: re-fetches on filter change and every 30s. keepPreviousData
  // keeps the previous filter's numbers on screen until the new fetch lands,
  // matching the old page's DOM-update-on-response behaviour.
  const usageQuery = useQuery({
    queryKey: ['portal-usage', filter],
    queryFn: () => get<ClientStats>('/api/client-stats', { params: { filter } }),
    refetchInterval: 30_000,
    placeholderData: keepPreviousData,
  });

  // All Time card: fetched once on load, deliberately NOT on the refresh
  // interval and keyed separately so selecting the "All Time" filter never
  // piggybacks on (or re-triggers) this card's data.
  const allTimeQuery = useQuery({
    queryKey: ['portal-alltime'],
    queryFn: () => get<ClientStats>('/api/client-stats', { params: { filter: 'all' } }),
    staleTime: Infinity,
  });

  const usage = usageQuery.isError ? null : (usageQuery.data ?? null);
  const allTime = allTimeQuery.isError ? null : (allTimeQuery.data ?? null);

  const filterLabel = FILTERS.find((f) => f.value === filter)?.label ?? 'Today';


  const connectedSince = formatDateTime(portal.connected_since, portal.timezone);
  const lastSeen = formatDateTime(portal.last_seen, portal.timezone);

  return (
    <PanelTimeZoneProvider timeZone={portal.timezone}>
      <div className="portal-page">
        {/* TOPBAR — no sidebar, no logout */}
        <header className="portal-topbar">
          <div className="portal-logo-text">
            <span className="portal-logo-dot" />
            Server Monitor
          </div>
          <PageStatus updatedAt={usageQuery.dataUpdatedAt} stale={usageQuery.isError} />
        </header>

        <main className="portal-main">
          {/* Hero */}
          <div className="portal-hero">
            <ClientAvatar online={portal.online} size="lg" />
            <div className="portal-hero-name">{portal.common_name || EMPTY}</div>
            <div className="portal-hero-ip">
              {portal.vpn_address ? <CopyText text={portal.vpn_address} /> : EMPTY}
            </div>
            <div className="portal-hero-badge-row">
              <span className={`dc-status ${portal.online ? 'is-online' : 'is-offline'}`}>
                {portal.online ? 'Online' : 'Offline'}
              </span>
            </div>
            {portal.online && connectedSince ? (
              <div className="portal-hero-time connected">Connected since {connectedSince}</div>
            ) : !portal.online && lastSeen ? (
              <div className="portal-hero-time last-seen">Last seen {lastSeen}</div>
            ) : null}
            <div className="portal-hero-divider" />
          </div>

          {/* Filter tabs — placed above the Usage card they control */}
          <div className="portal-filter-group">
            <Segmented<FilterValue>
              options={FILTERS.map((f) => ({ value: f.value, label: f.label }))}
              value={filter}
              onChange={setFilter}
            />
          </div>

          {/* Stats row: Usage (filtered) + All Time */}
          <div className="portal-stats-grid">
            <section className="portal-stat-card c-usage">
              <div className="portal-stat-card-title">
                Usage <span className="dc-period">{filterLabel}</span>
              </div>
              <div className="portal-stat-rows">
                <StatRow
                  dotColor="var(--color-primary)"
                  label="Total"
                  value={usage ? statText(usage.total_traffic_readable, usage.total_traffic) : EMPTY}
                  valueClass="total"
                />
                <StatRow
                  dotColor="var(--recv-color)"
                  label="Download"
                  value={usage ? statText(usage.bytes_received_readable, usage.bytes_received) : EMPTY}
                  valueClass="recv"
                />
                <StatRow
                  dotColor="var(--sent-color)"
                  label="Upload"
                  value={usage ? statText(usage.bytes_sent_readable, usage.bytes_sent) : EMPTY}
                  valueClass="sent"
                />
              </div>
            </section>

            <section className="portal-stat-card c-alltime">
              <div className="portal-stat-card-title">
                All time
              </div>
              <div className="portal-stat-rows">
                <StatRow
                  dotColor="var(--text-secondary)"
                  label="Total"
                  value={
                    allTime ? statText(allTime.total_traffic_readable, allTime.total_traffic) : EMPTY
                  }
                  valueClass="traffic-total"
                />
                <StatRow
                  dotColor="var(--recv-color)"
                  label="Download"
                  value={
                    allTime ? statText(allTime.bytes_received_readable, allTime.bytes_received) : EMPTY
                  }
                  valueClass="recv"
                />
                <StatRow
                  dotColor="var(--sent-color)"
                  label="Upload"
                  value={allTime ? statText(allTime.bytes_sent_readable, allTime.bytes_sent) : EMPTY}
                  valueClass="sent"
                />
              </div>
            </section>
          </div>
        </main>
      </div>
    </PanelTimeZoneProvider>
  );
}

// The portal entry (src/entries/portal.tsx) imports the default export.
export default PortalPage;
