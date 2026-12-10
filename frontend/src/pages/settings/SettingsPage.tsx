import { useEffect, useState } from 'react';
import { useParams } from 'react-router';
import { Alert, Button, Empty, Input, Select, Spin } from 'antd';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { Controller, useForm } from 'react-hook-form';
import type { Resolver } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';

import { postForm } from '@/api/http';
import { useSettings } from '@/api/queries/useSettings';
import { keys } from '@/api/queryKeys';
import PageShell from '@/components/ui/PageShell';
import { formatUtcOffset, isValidTimeZone, listTimeZones } from '@/utils/datetime';

import IPv6Card from './IPv6Card';

import './SettingsPage.css';

// ── Schemas ────────────────────────────────────────────────────────────────
// One zod schema per section, matching the key allow-lists in the Go
// handler (pages.go settingsSections). Every field is an optional string —
// the old server-rendered form had no validation, so neither does this one.
const generalSchema = z.object({
  addr: z.string().optional(),
  admin_user: z.string().optional(),
  admin_pass: z.string().optional(),
  poll_interval: z.string().optional(),
  panel_timezone: z
    .string()
    .optional()
    .refine((v) => !v || isValidTimeZone(v), 'Pick a time zone from the list'),
});

const openvpnSchema = z.object({
  openvpn_status_log: z.string().optional(),
  openvpn_cert_dir: z.string().optional(),
  openvpn_ipp_file: z.string().optional(),
  openvpn_server_config: z.string().optional(),
});

const wireguardSchema = z.object({
  wireguard_conf: z.string().optional(),
  wireguard_interface: z.string().optional(),
  wireguard_handshake_timeout: z.string().optional(),
});

type SettingsFormValues = z.infer<typeof generalSchema> &
  z.infer<typeof openvpnSchema> &
  z.infer<typeof wireguardSchema>;

type FieldName = keyof SettingsFormValues;

// ── Section / field definitions ────────────────────────────────────────────
// Labels, descriptions, warnings and placeholders are copied verbatim from
// templates/settings.html.
interface SettingsField {
  name: FieldName;
  label: string;
  placeholder?: string;
  /** Tertiary note rendered under the label. */
  description?: string;
  /** Amber note rendered under the label. */
  warning?: string;
  password?: boolean;
  /** Rendered as a searchable IANA time zone picker. */
  timezone?: boolean;
  autoComplete?: string;
}

// Built once: the zone list is static for the life of the page.
let zoneOptions: { value: string; label: string }[] | null = null;
function timeZoneOptions(current?: string) {
  if (!zoneOptions) {
    zoneOptions = listTimeZones().map((z) => ({ value: z, label: `${z} (${formatUtcOffset(z)})` }));
  }
  // Keep a stored zone selectable even if this browser's list lacks it.
  if (current && !zoneOptions.some((o) => o.value === current)) {
    return [{ value: current, label: current }, ...zoneOptions];
  }
  return zoneOptions;
}

interface SettingsSection {
  key: string;
  title: string;
  note: string;
  /** Heading of the form card: what the fields are, not the section name. */
  group: string;
  schema:
    | typeof generalSchema
    | typeof openvpnSchema
    | typeof wireguardSchema;
  fields: SettingsField[];
}

const SECTIONS: Record<string, SettingsSection> = {
  general: {
    key: 'general',
    title: 'General',
    note: 'Panel address, administrator credentials and refresh cadence.',
    group: 'Panel access',
    schema: generalSchema,
    fields: [
      {
        name: 'addr',
        label: 'Listening address',
        placeholder: '0.0.0.0:80',
        warning: 'Changing this restarts the panel',
      },
      {
        name: 'admin_user',
        label: 'Admin username',
        placeholder: 'admin',
        autoComplete: 'username',
      },
      {
        name: 'admin_pass',
        label: 'Admin password',
        placeholder: 'Leave empty to keep the current password',
        password: true,
        autoComplete: 'new-password',
      },
      {
        name: 'poll_interval',
        label: 'Poll interval',
        placeholder: '10s',
        description: 'Status refresh cadence for OpenVPN and WireGuard',
      },
      {
        name: 'panel_timezone',
        label: 'Time zone',
        timezone: true,
        description:
          'Every date and time in the panel is shown in this zone. Applies immediately and never changes stored data.',
      },
    ],
  },
  openvpn: {
    key: 'openvpn',
    title: 'OpenVPN',
    note: 'Where the panel reads OpenVPN status, certificates and client IPs.',
    group: 'File locations',
    schema: openvpnSchema,
    fields: [
      {
        name: 'openvpn_status_log',
        label: 'Status log path',
        placeholder: '/var/log/openvpn/status.log',
      },
      {
        name: 'openvpn_cert_dir',
        label: 'Certificate directory',
        placeholder: '/etc/openvpn/server/easy-rsa/pki/issued',
      },
      {
        name: 'openvpn_ipp_file',
        label: 'IPP file path',
        placeholder: '/etc/openvpn/server/ipp.txt',
      },
      {
        name: 'openvpn_server_config',
        label: 'Server config file',
        placeholder: '/etc/openvpn/server/server.conf',
      },
    ],
  },
  wireguard: {
    key: 'wireguard',
    title: 'WireGuard',
    note: 'Peer configuration and the interface the poller reads counters from.',
    group: 'Interface',
    schema: wireguardSchema,
    fields: [
      {
        name: 'wireguard_conf',
        label: 'Config file',
        placeholder: '/etc/wireguard/wg0.conf',
        description: 'Empty disables WireGuard monitoring',
      },
      { name: 'wireguard_interface', label: 'Interface', placeholder: 'wg0' },
      {
        name: 'wireguard_handshake_timeout',
        label: 'Handshake timeout',
        placeholder: '180s',
        description: 'How long after the last handshake a peer counts as online',
      },
    ],
  },
};

interface SaveResponse {
  ok: boolean;
  restarting: boolean;
}

type Flash = { type: 'success' | 'warning' | 'error'; message: string } | null;

// Settings page, one sub-page per section (/settings/:section). Values load
// from GET /api/settings/{section}; saving POSTs the section's fields
// form-urlencoded to /settings/{section} with Accept: application/json, which
// the Go handler answers with {"ok":true,"restarting":...} instead of the
// HTML 303 + flash redirect.
export function SettingsPage() {
  const { section: sectionParam = '' } = useParams();
  const section = SECTIONS[sectionParam];
  const queryClient = useQueryClient();
  const [flash, setFlash] = useState<Flash>(null);

  const settingsQuery = useSettings(section ? section.key : '');

  const { control, handleSubmit, reset } = useForm<SettingsFormValues>({
    resolver: section
      ? (zodResolver(section.schema) as Resolver<SettingsFormValues>)
      : undefined,
    defaultValues: {},
  });

  // (Re)populate the form whenever the section or its loaded values change.
  // admin_pass is write-only: it always loads empty, and the server keeps the
  // current password when it stays empty.
  useEffect(() => {
    setFlash(null);
    if (settingsQuery.data) {
      reset({ ...settingsQuery.data, admin_pass: '' });
    }
  }, [settingsQuery.data, reset, sectionParam]);

  const saveMutation = useMutation({
    mutationFn: (values: SettingsFormValues) => {
      if (!section) return Promise.reject(new Error('unknown section'));
      // Submit exactly the fields this section owns — never a key from
      // another section — with undefined normalized to '' (a present-but-
      // empty field, same as the old HTML form submitting empty inputs).
      const body: Record<string, string> = {};
      section.fields.forEach((field) => {
        body[field.name] = values[field.name] ?? '';
      });
      return postForm<SaveResponse>(`/settings/${section.key}`, body, {
        headers: { Accept: 'application/json' },
      });
    },
    onSuccess: (res) => {
      if (!section) return;
      if (res.restarting) {
        setFlash({
          type: 'warning',
          message:
            'Settings saved. Listening address changed — the service is restarting…',
        });
        return;
      }
      setFlash({ type: 'success', message: `${section.title} settings saved.` });
      // The password was consumed by the save; clear the write-only field.
      reset({ ...settingsQuery.data, admin_pass: '' });
      queryClient.invalidateQueries({ queryKey: keys.settings(section.key) });
      // A new panel time zone re-renders every date right away.
      if (section.key === 'general') {
        queryClient.invalidateQueries({ queryKey: keys.panelConfig() });
      }
    },
    onError: () => {
      setFlash({ type: 'error', message: 'Settings weren\'t saved. Check that the panel is running, then try again.' });
    },
  });

  if (!section) {
    return (
      <PageShell title="Settings" className="settings-page">
        <section className="dc-card settings-card">
          <Empty description="This settings section doesn't exist. Pick one from the sidebar." />
        </section>
      </PageShell>
    );
  }

  // While the restart banner is up the process is about to exit (systemd
  // restarts it); the form locks, mirroring the old page dying after save.
  const restarting = flash?.type === 'warning';

  return (
    <PageShell
      title={`${section.title} settings`}
      description={section.note}
      className="settings-page"
    >
      {flash ? (
        <Alert
          type={flash.type}
          message={flash.message}
          showIcon
          className="settings-flash"
        />
      ) : null}

      {settingsQuery.isLoading ? (
        <div className="settings-loading">
          <Spin />
        </div>
      ) : settingsQuery.isError ? (
        <Alert type="error" message="Settings couldn't be loaded. Reload the page to try again." showIcon />
      ) : (
        <form onSubmit={handleSubmit((values) => saveMutation.mutate(values))}>
          <section className="dc-card settings-card">
            <div className="dc-card-head">{section.group}</div>
            {section.fields.map((field) => (
              <div className="settings-field-row" key={field.name}>
                <div className="settings-field-label-wrap">
                  <label className="settings-field-label" htmlFor={field.name}>
                    {field.label}
                  </label>
                  {field.warning ? (
                    <div className="settings-field-note">{field.warning}</div>
                  ) : null}
                  {field.description ? (
                    <div className="settings-field-desc">{field.description}</div>
                  ) : null}
                </div>
                <div className="settings-field-input-wrap">
                  <Controller
                    name={field.name}
                    control={control}
                    render={({ field: controllerField }) =>
                      field.timezone ? (
                        <Select
                          id={field.name}
                          showSearch={{ optionFilterProp: 'label' }}
                          value={controllerField.value || 'UTC'}
                          onChange={controllerField.onChange}
                          onBlur={controllerField.onBlur}
                          options={timeZoneOptions(controllerField.value)}
                          disabled={restarting}
                          style={{ width: '100%' }}
                        />
                      ) : field.password ? (
                        <Input.Password
                          {...controllerField}
                          value={controllerField.value ?? ''}
                          id={field.name}
                          placeholder={field.placeholder}
                          autoComplete={field.autoComplete}
                          visibilityToggle
                          disabled={restarting}
                        />
                      ) : (
                        <Input
                          {...controllerField}
                          value={controllerField.value ?? ''}
                          id={field.name}
                          placeholder={field.placeholder}
                          autoComplete={field.autoComplete}
                          disabled={restarting}
                        />
                      )
                    }
                  />
                </div>
              </div>
            ))}
            <div className="settings-form-footer">
              <span className="settings-form-footer-note">
                Changes take effect after the panel restarts.
              </span>
              <Button
                type="primary"
                htmlType="submit"
                loading={saveMutation.isPending}
                disabled={restarting}
              >
                Save changes
              </Button>
            </div>
          </section>
        </form>
      )}

      {(section.key === 'wireguard' || section.key === 'openvpn') && (
        <IPv6Card service={section.key} title={section.title} />
      )}
    </PageShell>
  );
}

export default SettingsPage;
