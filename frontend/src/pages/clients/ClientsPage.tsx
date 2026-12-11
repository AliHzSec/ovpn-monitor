// pages/clients/ClientsPage.tsx — React port of the legacy #page-clients
// section of templates/dashboard.html, restyled with antd.
//
// Online tab: fetches ?filter=today (same query as the Today tab), so the
// traffic column shows each connected client's usage today, not just its
// current connection. Rows are filtered on `online === true` — the server-computed live signal (OpenVPN
// status-log watcher + WireGuard handshakes).
//
// Period tabs (Today / 7 / 15 / 30 / 60 / 90 Days): /api/clients LEFT JOINs sessions
// inside the window, so it returns EVERY registered client and merely zeroes
// the traffic of the ones that were idle in that period. The table therefore
// keeps only clients with activity in the window (see activeInPeriod).

import { useMemo, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router';
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { Empty, Input, Segmented, Skeleton, Table, Tooltip } from 'antd';
import type { TableProps } from 'antd';
import { RightOutlined, SearchOutlined } from '@ant-design/icons';

import { get } from '@/api/http';
import { keys } from '@/api/queryKeys';
import ClientAvatar from '@/components/ui/ClientAvatar';
import PageShell from '@/components/ui/PageShell';
import StatCard from '@/components/ui/StatCard';
import { useMediaQuery } from '@/hooks/useMediaQuery';
import type { Client } from '@/models/types';
import { useDateTime } from '@/time/PanelTimeZone';
import { formatBytes, relativeTime, relativeTimeShort } from '@/utils/format';

import './ClientsPage.css';

type FilterKey = 'online' | 'today' | 'week' | '15d' | 'month' | '60d' | '90d' | 'all';
type SortCol = 'name' | 'status' | 'total' | 'time';
type SortOrder = 'ascend' | 'descend';

// antd cycles a header through its sortDirections and, by default, ends in
// "cancelled" — a state that reports no column, so a third click went dead.
// Repeating the first direction makes the cycle a pure toggle. Names start
// A→Z; numbers and times start largest/newest first.
const SORT_NUMERIC: SortOrder[] = ['descend', 'ascend', 'descend'];
const SORT_TEXT: SortOrder[] = ['ascend', 'descend', 'ascend'];

const FILTER_LABELS: Record<FilterKey, string> = {
  online: 'Online',
  today: 'Today',
  week: '7 days',
  '15d': '15 days',
  month: '30 days',
  '60d': '60 days',
  '90d': '90 days',
  all: 'All time',
};

const FILTER_KEYS = Object.keys(FILTER_LABELS) as FilterKey[];
const DEFAULT_FILTER: FilterKey = 'online';

const EMPTY_TEXT: Record<FilterKey, { title: string; sub: string }> = {
  online: { title: 'No clients online right now', sub: 'Connected clients appear here live' },
  today: { title: 'No client activity today', sub: 'Try a longer period or clear the search' },
  week: { title: 'No client activity in the last 7 days', sub: 'Try a longer period or clear the search' },
  '15d': { title: 'No client activity in the last 15 days', sub: 'Try a longer period or clear the search' },
  month: { title: 'No client activity in the last 30 days', sub: 'Try a longer period or clear the search' },
  '60d': { title: 'No client activity in the last 60 days', sub: 'Try a longer period or clear the search' },
  '90d': { title: 'No client activity in the last 90 days', sub: 'Try All time or clear the search' },
  all: { title: 'No clients found', sub: 'Try adjusting the search term' },
};

function parseFilter(raw: string | null): FilterKey {
  return raw && (FILTER_KEYS as string[]).includes(raw) ? (raw as FilterKey) : DEFAULT_FILTER;
}

// The Online tab shows today's usage of connected clients; every other tab
// maps 1:1 onto the server-side traffic filter.
function apiFilterFor(filter: FilterKey): string {
  return filter === 'online' ? 'today' : filter;
}

function isPeriod(filter: FilterKey): boolean {
  return filter !== 'online' && filter !== 'all';
}

// A client counts as active in a period window when it is connected now, moved
// traffic in the window, or had a session in it (connected_since is the
// MAX(connected_since) of the window's sessions, empty when there were none).
function activeInPeriod(c: Client): boolean {
  return c.online || c.total_traffic > 0 || c.connected_since > 0;
}

// The timestamp "Last Activity" is based on: when an online client
// connected, or when an offline client was last seen.
function relevantEpoch(c: Client): number {
  return c.online
    ? c.connected_since || c.last_seen || 0
    : c.last_seen || c.connected_since || 0;
}

function StatusPill({ online }: { online: boolean }) {
  return (
    <span className={`dc-status ${online ? 'is-online' : 'is-offline'}`}>
      {online ? 'Online' : 'Offline'}
    </span>
  );
}

// Connection-type tags: how the client is connected right now (can be both).
function ProtoTags({ c }: { c: Client }) {
  if (!c.online) return null;
  return (
    <>
      {c.online_openvpn ? <span className="dc-tag dc-tag-ovpn">OVPN</span> : null}
      {c.online_wireguard ? <span className="dc-tag dc-tag-wg">WG</span> : null}
    </>
  );
}

// `inline` is the phone variant: one compact line under the name
// ("connected 5h ago") instead of the desktop column's two-line stack.
function ActivityTime({ c, inline = false }: { c: Client; inline?: boolean }) {
  const { dateTime } = useDateTime();
  const epoch = relevantEpoch(c);
  const rel = (inline ? relativeTimeShort : relativeTime)(epoch);
  const exact = dateTime(epoch);
  const kind = <span className="clients-time-kind">{c.online ? 'connected' : 'last seen'}</span>;
  const text = inline ? (
    <span className="clients-time is-inline">
      {kind} <span className="clients-time-rel">{rel}</span>
    </span>
  ) : (
    <span className="clients-time">
      <span className="clients-time-rel">{rel}</span>
      {kind}
    </span>
  );
  return exact ? <Tooltip title={exact}>{text}</Tooltip> : text;
}

export function ClientsPage() {
  const navigate = useNavigate();
  const { isMobile } = useMediaQuery();

  // The active filter lives in the URL (?filter=week) so it survives a reload
  // and the round-trip through a client's detail page.
  const [searchParams, setSearchParams] = useSearchParams();
  const filter = parseFilter(searchParams.get('filter'));
  const [search, setSearch] = useState('');
  const [sortCol, setSortCol] = useState<SortCol>('total');
  const [sortDir, setSortDir] = useState<1 | -1>(-1);
  const [userHasSorted, setUserHasSorted] = useState(false);

  // Same key and queryFn contract as useClients(), plus the page-specific
  // polling: 5s auto-refresh, keeping previous data visible so a filter
  // switch fades subtly instead of flashing a skeleton.
  const { data, isPending, isPlaceholderData } = useQuery({
    queryKey: keys.clients(apiFilterFor(filter)),
    queryFn: () => get<Client[]>('/api/clients', { params: { filter: apiFilterFor(filter) } }),
    refetchInterval: 5000,
    placeholderData: keepPreviousData,
  });

  const clients = useMemo(() => data ?? [], [data]);
  const loaded = data !== undefined;

  // Rows the active tab covers, before search.
  const inTab = useMemo(() => {
    if (filter === 'online') return clients.filter((c) => c.online);
    if (isPeriod(filter)) return clients.filter(activeInPeriod);
    return clients;
  }, [clients, filter]);

  // Stat cards: the Clients card always describes the full registered set;
  // the Traffic card sums the fetched period (today on the Online tab).
  const stats = useMemo(() => {
    const total = clients.length;
    const online = clients.filter((c) => c.online).length;
    const offline = total - online;
    const pctOn = total ? Math.round((online / total) * 100) : 0;
    const pctOff = total ? 100 - pctOn : 0;
    const recv = clients.reduce((s, c) => s + (c.bytes_received || 0), 0);
    const sent = clients.reduce((s, c) => s + (c.bytes_sent || 0), 0);
    return { total, online, offline, pctOn, pctOff, recv, sent, traffic: recv + sent };
  }, [clients]);

  const periodLabel = filter === 'online' ? FILTER_LABELS.today : FILTER_LABELS[filter];

  // Table view: tab rows, then search, then sort.
  const visible = useMemo(() => {
    let rows = inTab.slice();
    const q = search.trim().toLowerCase();
    if (q) rows = rows.filter((c) => c.common_name.toLowerCase().includes(q));

    if (!userHasSorted) {
      // Pre-user-sort default: online clients first (legacy behavior), total
      // traffic descending as the tiebreak (the default sort column).
      rows.sort(
        (a, b) =>
          (b.online ? 1 : 0) - (a.online ? 1 : 0) || b.total_traffic - a.total_traffic,
      );
    } else {
      const keyOf: Record<SortCol, (c: Client) => number | string> = {
        name: (c) => c.common_name.toLowerCase(),
        status: (c) => (c.online ? 1 : 0),
        total: (c) => c.total_traffic,
        time: (c) => relevantEpoch(c),
      };
      const key = keyOf[sortCol];
      // sortDir 1 = ascending, -1 = descending (matches sortOrderFor below).
      rows.sort((a, b) => {
        const av = key(a);
        const bv = key(b);
        if (av < bv) return -sortDir;
        if (av > bv) return sortDir;
        return 0;
      });
    }
    return rows;
  }, [inTab, search, userHasSorted, sortCol, sortDir]);

  const visibleTraffic = useMemo(
    () =>
      visible.reduce((s, c) => s + (c.bytes_received || 0) + (c.bytes_sent || 0), 0),
    [visible],
  );

  const footerCount =
    `${visible.length} client${visible.length !== 1 ? 's' : ''}` +
    (visible.length ? ` · ${formatBytes(visibleTraffic)} ${periodLabel.toLowerCase()}` : '');

  const filterOptions = FILTER_KEYS.map((key) => ({
    value: key,
    label:
      key === 'online' && loaded ? (
        <span className="clients-seg-label">
          Online <span className="clients-seg-count">{stats.online}</span>
        </span>
      ) : (
        FILTER_LABELS[key]
      ),
  }));

  function handleFilterChange(value: FilterKey) {
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        if (value === DEFAULT_FILTER) next.delete('filter');
        else next.set('filter', value);
        return next;
      },
      { replace: true },
    );
    // Switching filter resets any user-chosen sort back to the default.
    setUserHasSorted(false);
    setSortCol('total');
    setSortDir(-1);
  }

  function handleSort(col: SortCol, order: SortOrder) {
    setSortCol(col);
    setSortDir(order === 'ascend' ? 1 : -1);
    setUserHasSorted(true);
  }

  function sortOrderFor(col: SortCol): SortOrder | null {
    return userHasSorted && sortCol === col ? (sortDir === 1 ? 'ascend' : 'descend') : null;
  }

  const openClient = (c: Client) => navigate(`/panel/clients/${encodeURIComponent(c.common_name)}`);

  const nameColumn: NonNullable<TableProps<Client>['columns']>[number] = {
    title: 'Client',
    key: 'name',
    sorter: true,
    sortDirections: SORT_TEXT,
    sortOrder: sortOrderFor('name'),
    render: (_, c) => (
      <span className="clients-cell-name">
        <ClientAvatar online={c.online} />
        <span className="clients-name-stack">
          <span className="clients-name-text">{c.common_name}</span>
          {isMobile ? (
            <>
              {/* Phones: the time line says "connected…" / "last seen…" and
                  the avatar tint repeats it, so the status pill is dropped to
                  keep each row to three short lines. */}
              <span className="clients-name-meta">
                <ActivityTime c={c} inline />
                <ProtoTags c={c} />
              </span>
            </>
          ) : null}
        </span>
      </span>
    ),
  };

  const totalColumn: NonNullable<TableProps<Client>['columns']>[number] = {
    title: 'Total',
    key: 'total',
    align: isMobile ? 'right' : undefined,
    width: isMobile ? 96 : undefined,
    sorter: true,
    sortOrder: sortOrderFor('total'),
    render: (_, c) => (
      <span className="clients-total">
        <span className={`clients-total-text${c.total_traffic ? '' : ' is-zero'}`}>
          {c.total_traffic_readable || formatBytes(c.total_traffic)}
        </span>
      </span>
    ),
  };

  const chevronColumn: NonNullable<TableProps<Client>['columns']>[number] = {
    title: '',
    key: 'expand',
    className: 'clients-col-expand',
    width: isMobile ? 28 : 48,
    render: () => <RightOutlined className="clients-chevron" />,
  };

  // Phones get a stacked 3-column layout (status and time fold into the name
  // and total cells) instead of a sideways-scrolling 5-column table.
  const columns: TableProps<Client>['columns'] = isMobile
    ? [nameColumn, totalColumn, chevronColumn]
    : [
        nameColumn,
        {
          title: 'Status',
          key: 'status',
          sorter: true,
          sortOrder: sortOrderFor('status'),
          render: (_, c) => (
            <span className="clients-status-cell">
              <StatusPill online={c.online} />
              <ProtoTags c={c} />
            </span>
          ),
        },
        totalColumn,
        {
          title: 'Last Activity',
          key: 'time',
          sorter: true,
          sortOrder: sortOrderFor('time'),
          render: (_, c) => <ActivityTime c={c} />,
        },
        chevronColumn,
      ];

  const showSkeleton = isPending && !loaded;
  const empty = EMPTY_TEXT[filter];

  return (
    <PageShell title="Clients" className="clients-page">
      <div className="clients-stats-grid">
        <StatCard title="Registered" value={loaded ? stats.total : '—'}>
          <div className="clients-stat-rows">
            <div className="clients-stat-row">
              <span className="clients-stat-row-label">
                <span className="clients-dot" style={{ background: 'var(--color-success)' }} />
                Online
              </span>
              <span className="clients-stat-row-value">
                {loaded ? stats.online : '—'}
                {loaded ? <span className="clients-pct">({stats.pctOn}%)</span> : null}
              </span>
            </div>
            <div className="clients-stat-row">
              <span className="clients-stat-row-label">
                <span className="clients-dot is-hollow" />
                Offline
              </span>
              <span className="clients-stat-row-value">
                {loaded ? stats.offline : '—'}
                {loaded ? <span className="clients-pct">({stats.pctOff}%)</span> : null}
              </span>
            </div>
            {isPeriod(filter) ? (
              <div className="clients-stat-row">
                <span className="clients-stat-row-label">
                  <span className="clients-dot" style={{ background: 'var(--color-primary)' }} />
                  Active · {FILTER_LABELS[filter]}
                </span>
                <span className="clients-stat-row-value">{loaded ? inTab.length : '—'}</span>
              </div>
            ) : null}
          </div>
          <div className="clients-ratio-bar">
            <div
              className="clients-ratio-bar-fill"
              style={{ width: `${loaded ? stats.pctOn : 0}%` }}
            />
          </div>
        </StatCard>

        <StatCard
          title={
            <>
              Traffic <span className="dc-period">{periodLabel}</span>
            </>
          }
          value={loaded ? formatBytes(stats.traffic) : '—'}
        >
          <div className="clients-stat-rows">
            <div className="clients-stat-row">
              <span className="clients-stat-row-label">
                <span className="clients-dot" style={{ background: 'var(--recv-color)' }} />
                Download
              </span>
              <span className="clients-stat-row-value">
                {loaded ? formatBytes(stats.recv) : '—'}
              </span>
            </div>
            <div className="clients-stat-row">
              <span className="clients-stat-row-label">
                <span className="clients-dot" style={{ background: 'var(--sent-color)' }} />
                Upload
              </span>
              <span className="clients-stat-row-value">
                {loaded ? formatBytes(stats.sent) : '—'}
              </span>
            </div>
          </div>
        </StatCard>
      </div>

      <div className="clients-controls">
        <div className="clients-filter-scroll">
          <Segmented<FilterKey>
            value={filter}
            onChange={handleFilterChange}
            options={filterOptions}
            aria-label="Filter clients"
          />
        </div>
        <Input
          className="clients-search"
          allowClear
          prefix={<SearchOutlined className="clients-search-icon" />}
          placeholder="Search clients"
          aria-label="Search clients"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
      </div>

      <section className="dc-card clients-table-card">
        {showSkeleton ? (
          <div className="clients-skeleton">
            <Skeleton active title={false} paragraph={{ rows: 5 }} />
          </div>
        ) : (
          // Dim only while a filter switch is showing the previous tab's rows,
          // not on every 5s background poll.
          <div className={`clients-table-fade${isPlaceholderData ? ' is-fetching' : ''}`}>
            <Table<Client>
              columns={columns}
              dataSource={visible}
              rowKey="common_name"
              pagination={false}
              tableLayout={isMobile ? 'fixed' : undefined}
              showSorterTooltip={false}
              sortDirections={SORT_NUMERIC}
              onChange={(_pagination, _filters, sorter) => {
                const single = Array.isArray(sorter) ? sorter[0] : sorter;
                const col = single?.columnKey as SortCol | undefined;
                if (col && single.order) handleSort(col, single.order);
              }}
              rowClassName={(c, index) => {
                const prev = index > 0 ? visible[index - 1] : undefined;
                // First offline row after the online block: draw a divider so
                // the two groups separate visually in the default sort.
                const groupStart = !userHasSorted && prev?.online && !c.online;
                return `clients-row ${c.online ? 'is-online' : 'is-offline'}${groupStart ? ' is-group-start' : ''}`;
              }}
              onRow={(c) => ({
                tabIndex: 0,
                onClick: () => openClient(c),
                onKeyDown: (e) => {
                  if (e.key === 'Enter') openClient(c);
                },
              })}
              locale={{
                emptyText: (
                  <Empty
                    image={Empty.PRESENTED_IMAGE_SIMPLE}
                    description={
                      <span className="clients-empty">
                        <span className="clients-empty-title">
                          {search.trim() ? 'No clients match your search' : empty.title}
                        </span>
                        <span className="clients-empty-sub">{empty.sub}</span>
                      </span>
                    }
                  />
                ),
              }}
            />
          </div>
        )}
      </section>

      <div className="clients-footer">{loaded ? footerCount : 'Loading…'}</div>
    </PageShell>
  );
}

export default ClientsPage;
