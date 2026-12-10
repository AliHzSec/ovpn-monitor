// pages/logs/LogsPage.tsx — tail of the OpenVPN / WireGuard systemd journal
// (GET /api/service/{name}/logs), newest at the bottom. Service, level and
// line count live in the URL / state; auto-refresh polls every 5s and keeps the
// view pinned to the bottom only while the reader is already there.

import { useLayoutEffect, useMemo, useRef, useState } from 'react';
import { useSearchParams } from 'react-router';
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { Button, Input, Segmented, Select, Switch } from 'antd';
import { ReloadOutlined, SearchOutlined } from '@ant-design/icons';

import { HttpError, get } from '@/api/http';
import { keys } from '@/api/queryKeys';
import PageShell from '@/components/ui/PageShell';
import type { LogLevel, LogService, ServiceLogs } from '@/models/types';

import './LogsPage.css';

const SERVICES: { value: LogService; label: string }[] = [
  { value: 'openvpn', label: 'OpenVPN' },
  { value: 'wireguard', label: 'WireGuard' },
];

const LEVELS: { value: LogLevel; label: string }[] = [
  { value: '', label: 'All' },
  { value: 'warning', label: 'Warnings & errors' },
  { value: 'err', label: 'Errors' },
];

const LINE_OPTIONS = [200, 400, 1000, 2000].map((n) => ({ value: n, label: `${n} lines` }));

const REFRESH_MS = 5000;

// Why a service's journal can legitimately be empty.
const EMPTY_HINT: Record<LogService, string> = {
  openvpn:
    'If server.conf has a "log" or "log-append" directive, OpenVPN writes to that file instead of the journal.',
  wireguard:
    'wg-quick only logs when the interface goes up or down; the WireGuard kernel module does not log handshakes.',
};

function parseService(raw: string | null): LogService {
  return raw === 'wireguard' ? 'wireguard' : 'openvpn';
}

function pad(n: number): string {
  return String(n).padStart(2, '0');
}

// Local "YYYY-MM-DD HH:MM:SS", matching the timestamps elsewhere in the panel.
function formatTime(ms: number): string {
  if (!ms) return '';
  const d = new Date(ms);
  return (
    `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ` +
    `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
  );
}

// Syslog priority → row tone: 0–3 error, 4 warning, everything else plain.
function toneOf(priority: number): string {
  if (priority <= 3) return ' is-err';
  if (priority === 4) return ' is-warn';
  return '';
}

function errorText(error: unknown): string {
  if (error instanceof HttpError) {
    const data = error.response.data;
    if (data && typeof data === 'object' && 'error' in data && typeof data.error === 'string') {
      return data.error;
    }
    return `Request failed (${error.status})`;
  }
  return 'Could not load the logs.';
}

export default function LogsPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const service = parseService(searchParams.get('service'));
  const [level, setLevel] = useState<LogLevel>('');
  const [lines, setLines] = useState(400);
  const [follow, setFollow] = useState(true);
  const [search, setSearch] = useState('');

  const { data, error, isPending, isFetching, refetch } = useQuery({
    queryKey: keys.serviceLogs(service, lines, level),
    queryFn: () =>
      get<ServiceLogs>(`/api/service/${service}/logs`, { params: { lines, priority: level } }),
    refetchInterval: follow ? REFRESH_MS : false,
    placeholderData: keepPreviousData,
  });

  const entries = useMemo(() => data?.entries ?? [], [data]);
  const shown = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return entries;
    return entries.filter(
      (e) => e.message.toLowerCase().includes(q) || e.ident.toLowerCase().includes(q),
    );
  }, [entries, search]);

  // Stick to the bottom: after each render, scroll down if the reader was at
  // (or near) the bottom before the update, or on the first paint of a view.
  const boxRef = useRef<HTMLDivElement>(null);
  const atBottomRef = useRef(true);
  const viewKey = `${service}|${level}|${lines}|${search}`;
  const lastViewKey = useRef('');
  useLayoutEffect(() => {
    const box = boxRef.current;
    if (!box) return;
    if (lastViewKey.current !== viewKey || atBottomRef.current) {
      box.scrollTop = box.scrollHeight;
      atBottomRef.current = true;
    }
    lastViewKey.current = viewKey;
  }, [shown, viewKey]);

  const onScroll = () => {
    const box = boxRef.current;
    if (box) atBottomRef.current = box.scrollHeight - box.scrollTop - box.clientHeight < 40;
  };

  const setService = (value: LogService) => {
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        if (value === 'openvpn') next.delete('service');
        else next.set('service', value);
        return next;
      },
      { replace: true },
    );
  };

  const unit = data?.unit;
  const count = shown.length;

  return (
    <PageShell title="Service Logs" className="logs-page">
      <div className="logs-controls">
        <Segmented<LogService> value={service} onChange={setService} options={SERVICES} />
        <Segmented<LogLevel> value={level} onChange={setLevel} options={LEVELS} />
      </div>

      <section className="dc-card logs-card">
        <div className="logs-toolbar">
          <div className="logs-toolbar-left">
            <span className="dc-card-head-text">Journal</span>
            {unit ? <span className="logs-unit">{unit}</span> : null}
            <span className="logs-count">
              {isPending ? '' : `${count} entr${count === 1 ? 'y' : 'ies'}`}
            </span>
          </div>
          <div className="logs-toolbar-right">
            <Input
              className="logs-search"
              allowClear
              placeholder="Filter messages"
              prefix={<SearchOutlined className="logs-search-icon" />}
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
            <Select<number>
              className="logs-lines"
              value={lines}
              onChange={setLines}
              options={LINE_OPTIONS}
              popupMatchSelectWidth={false}
            />
            <label className="logs-follow">
              <Switch size="small" checked={follow} onChange={setFollow} />
              Auto-refresh
            </label>
            <Button icon={<ReloadOutlined spin={isFetching} />} onClick={() => refetch()}>
              Refresh
            </Button>
          </div>
        </div>

        <div className="logs-box" ref={boxRef} onScroll={onScroll} role="log" aria-live="off">
          {error && !data ? (
            <div className="logs-empty is-err">{errorText(error)}</div>
          ) : isPending ? (
            <div className="logs-empty">Loading…</div>
          ) : count === 0 ? (
            <div className="logs-empty">
              {search
                ? 'No log lines match the filter.'
                : level
                  ? 'No entries at this level.'
                  : 'No journal entries for this service.'}
              {!search && !level ? <div className="logs-hint">{EMPTY_HINT[service]}</div> : null}
            </div>
          ) : (
            shown.map((e, i) => (
              <div key={`${e.time}-${i}`} className={`logs-line${toneOf(e.priority)}`}>
                <span className="logs-time">{formatTime(e.time)}</span>
                {e.ident ? <span className="logs-ident">{e.ident}</span> : null}
                <span className="logs-msg">{e.message}</span>
              </div>
            ))
          )}
        </div>
        {error && data ? (
          <div className="logs-stale">Refresh failed: {errorText(error)}. Showing the last result.</div>
        ) : null}
      </section>
    </PageShell>
  );
}
