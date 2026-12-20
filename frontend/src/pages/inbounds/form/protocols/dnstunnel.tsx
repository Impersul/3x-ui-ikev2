import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { useWatch } from 'react-hook-form';
import { Alert, Button, Checkbox, Divider, Input, InputNumber, Select, Space, Switch } from 'antd';

import { NativeSelect } from '@/components/form/NativeSelect';
import { FormField } from '@/components/form/rhf';
import { selectTagRender } from '@/components/form';
import { HttpUtil } from '@/utils';

interface DnstunnelStatus {
  installed: boolean;
  version?: string;
  running?: boolean;
  listenAddress?: string;
  autoBind?: boolean;
  autoBindKind?: 'private' | 'primary';
  bindWarning?: string;
  baseZone?: string;
  activeClients?: number;
  sessions?: number;
  error?: string;
}

type DnstunnelServiceAction = 'start' | 'stop' | 'restart' | 'reload';

function DnstunnelStatusBanner() {
  const { t } = useTranslation();
  const [busy, setBusy] = useState<DnstunnelServiceAction | 'refresh' | null>(null);
  const statusQuery = useQuery({
    queryKey: ['dnstunnelStatus'],
    queryFn: async () => {
      const msg = await HttpUtil.get<DnstunnelStatus>(
        '/panel/api/inbounds/dnstunnelStatus',
        undefined,
        {
          silent: true,
        },
      );
      if (!msg?.success || !msg.obj) throw new Error(msg?.msg || 'dnstunnel status failed');
      return msg.obj;
    },
  });
  const status = statusQuery.data ?? null;
  const failed = statusQuery.isError;

  async function refresh() {
    setBusy('refresh');
    try {
      await statusQuery.refetch();
    } finally {
      setBusy(null);
    }
  }

  async function runAction(action: DnstunnelServiceAction) {
    setBusy(action);
    try {
      await HttpUtil.post(`/panel/api/inbounds/dnstunnelService/${action}`);
      await statusQuery.refetch();
    } finally {
      setBusy(null);
    }
  }

  const installed = status?.installed === true;
  const running = status?.running === true;
  const controlsDisabled = !installed || busy !== null;
  const summary = status
    ? [
        status.version,
        running
          ? t('pages.inbounds.form.dnstunnelServiceActive')
          : t('pages.inbounds.form.dnstunnelServiceInactive'),
        status.listenAddress
          ? status.autoBind
            ? `${status.listenAddress} (${t(
                status.autoBindKind === 'primary'
                  ? 'pages.inbounds.form.dnstunnelAutoBindPrimary'
                  : 'pages.inbounds.form.dnstunnelAutoBind',
              )})`
            : status.listenAddress
          : null,
        status.baseZone,
        status.activeClients != null
          ? t('pages.inbounds.form.dnstunnelClients', { count: status.activeClients })
          : null,
        status.sessions != null
          ? t('pages.inbounds.form.dnstunnelSessions', { count: status.sessions })
          : null,
      ]
        .filter(Boolean)
        .join(' · ')
    : '';

  return (
    <Alert
      type={failed || (status && !installed) ? 'warning' : running ? 'success' : 'info'}
      showIcon
      style={{ marginBottom: 16 }}
      title={t('pages.inbounds.form.dnstunnelStatus')}
      description={
        <>
          <div>
            {failed
              ? t('pages.inbounds.form.dnstunnelStatusFailed')
              : status && !installed
                ? t('pages.inbounds.form.dnstunnelNotInstalled')
                : summary}
            {status?.error ? ` (${status.error})` : ''}
            {status?.bindWarning ? ` (${status.bindWarning})` : ''}
          </div>
          <Space wrap style={{ marginTop: 8 }}>
            <Button
              size="small"
              disabled={controlsDisabled}
              loading={busy === 'reload'}
              onClick={() => void runAction('reload')}
            >
              {t('pages.inbounds.form.dnstunnelReload')}
            </Button>
            <Button
              size="small"
              disabled={controlsDisabled}
              loading={busy === 'restart'}
              onClick={() => void runAction('restart')}
            >
              {t('pages.inbounds.form.dnstunnelRestart')}
            </Button>
            <Button
              size="small"
              disabled={controlsDisabled}
              loading={busy === 'start'}
              onClick={() => void runAction('start')}
            >
              {t('pages.inbounds.form.dnstunnelStart')}
            </Button>
            <Button
              size="small"
              disabled={controlsDisabled}
              loading={busy === 'stop'}
              onClick={() => void runAction('stop')}
            >
              {t('pages.inbounds.form.dnstunnelStop')}
            </Button>
            <Button size="small" loading={busy === 'refresh'} onClick={() => void refresh()}>
              {t('refresh')}
            </Button>
          </Space>
        </>
      }
    />
  );
}

// The DNS records the operator must publish for the tunnel zone to reach
// this server, computed live from the form fields. The A record target is
// this server's public IP, which the panel does not know, so it stays a
// placeholder the operator fills in at their DNS provider.
function DnstunnelDnsRecords() {
  const { t } = useTranslation();
  const baseZone = (useWatch({ name: 'settings.baseZone' }) as string | undefined)?.trim();
  const nameserverHost = (
    useWatch({ name: 'settings.nameserverHost' }) as string | undefined
  )?.trim();
  const zone = baseZone || 'tunnel.example.com';
  const host = nameserverHost || 'ns.example.com';
  return (
    <Alert
      type="info"
      showIcon
      style={{ marginBottom: 16 }}
      title={t('pages.inbounds.form.dnstunnelDnsRecords')}
      description={
        <>
          <div>{t('pages.inbounds.form.dnstunnelDnsRecordsHint')}</div>
          <div style={{ fontFamily: 'monospace', marginTop: 8 }}>
            <div>{`${host}.  A  <${t('pages.inbounds.form.dnstunnelServerIp')}>`}</div>
            <div>{`${zone}.  NS  ${host}.`}</div>
          </div>
        </>
      }
    />
  );
}

export default function DnstunnelFields() {
  const { t } = useTranslation();
  const allowPrivate = useWatch({ name: 'settings.allowPrivate' }) as boolean | undefined;
  return (
    <>
      <DnstunnelStatusBanner />
      <Divider titlePlacement="start">{t('pages.inbounds.form.dnstunnelConnection')}</Divider>
      <FormField
        name={['settings', 'baseZone']}
        label={t('pages.inbounds.form.dnstunnelBaseZone')}
        tooltip={t('pages.inbounds.form.dnstunnelBaseZoneHint')}
      >
        <Input placeholder="tunnel.example.com" />
      </FormField>
      <FormField
        name={['settings', 'nameserverHost']}
        label={t('pages.inbounds.form.dnstunnelNameserverHost')}
        tooltip={t('pages.inbounds.form.dnstunnelNameserverHostHint')}
      >
        <Input placeholder="ns.example.com" />
      </FormField>
      <DnstunnelDnsRecords />
      <FormField
        name={['settings', 'resolvers']}
        label={t('pages.inbounds.form.dnstunnelResolvers')}
        tooltip={t('pages.inbounds.form.dnstunnelResolversHint')}
      >
        <Select
          mode="tags"
          tagRender={selectTagRender}
          tokenSeparators={[',', ' ']}
          open={false}
          placeholder="1.1.1.1, 8.8.8.8"
        />
      </FormField>

      <Divider titlePlacement="start">{t('pages.inbounds.form.dnstunnelEngines')}</Divider>
      <FormField
        name={['settings', 'engines', 'soar']}
        label={t('pages.inbounds.form.dnstunnelEngineSoar')}
        tooltip={t('pages.inbounds.form.dnstunnelEnginesHint')}
        valueProp="checked"
      >
        <Checkbox />
      </FormField>
      <FormField
        name={['settings', 'engines', 'cotten']}
        label={t('pages.inbounds.form.dnstunnelEngineCotten')}
        valueProp="checked"
      >
        <Checkbox />
      </FormField>
      <FormField
        name={['settings', 'engines', 'masterdns']}
        label={t('pages.inbounds.form.dnstunnelEngineMasterdns')}
        valueProp="checked"
      >
        <Checkbox />
      </FormField>
      <FormField
        name={['settings', 'soarCountry']}
        label={t('pages.inbounds.form.dnstunnelSoarCountry')}
        tooltip={t('pages.inbounds.form.dnstunnelSoarCountryHint')}
      >
        <NativeSelect
          options={[
            { value: 'IR', label: t('pages.inbounds.form.dnstunnelSoarCountryIran') },
            { value: 'GLOBAL', label: t('pages.inbounds.form.dnstunnelSoarCountryGlobal') },
          ]}
        />
      </FormField>
      <FormField
        name={['settings', 'soarPreset']}
        label={t('pages.inbounds.form.dnstunnelSoarPreset')}
        tooltip={t('pages.inbounds.form.dnstunnelSoarPresetHint')}
      >
        <NativeSelect
          options={[
            { value: 'stability', label: t('pages.inbounds.form.dnstunnelSoarPresetStability') },
            { value: 'balanced', label: t('pages.inbounds.form.dnstunnelSoarPresetBalanced') },
            {
              value: 'performance',
              label: t('pages.inbounds.form.dnstunnelSoarPresetPerformance'),
            },
          ]}
        />
      </FormField>

      <Divider titlePlacement="start">{t('pages.inbounds.form.dnstunnelBehavior')}</Divider>
      <FormField
        name={['settings', 'allowPorts']}
        label={t('pages.inbounds.form.dnstunnelAllowPorts')}
        tooltip={t('pages.inbounds.form.dnstunnelAllowPortsHint')}
        transform={{
          input: (value) => (Array.isArray(value) ? value.map((port) => String(port)) : value),
          output: (value) => {
            if (!Array.isArray(value)) return value;
            const ports = value
              .map((port) => Number(port))
              .filter((port) => Number.isInteger(port) && port >= 1 && port <= 65535);
            return [...new Set(ports)];
          },
        }}
      >
        <Select
          mode="tags"
          tagRender={selectTagRender}
          tokenSeparators={[',', ' ']}
          open={false}
          placeholder="80, 443"
        />
      </FormField>
      <FormField
        name={['settings', 'allowPrivate']}
        label={t('pages.inbounds.form.dnstunnelAllowPrivate')}
        tooltip={t('pages.inbounds.form.dnstunnelAllowPrivateHint')}
        valueProp="checked"
      >
        <Switch />
      </FormField>
      {allowPrivate && (
        <Alert
          type="warning"
          showIcon
          style={{ marginBottom: 16 }}
          title={t('pages.inbounds.form.dnstunnelAllowPrivateWarning')}
        />
      )}
      <FormField
        name={['settings', 'maxSessions']}
        label={t('pages.inbounds.form.dnstunnelMaxSessions')}
      >
        <InputNumber min={0} style={{ width: '100%' }} />
      </FormField>
      <FormField
        name={['settings', 'cottenMaxSessions']}
        label={t('pages.inbounds.form.dnstunnelCottenMaxSessions')}
      >
        <InputNumber min={0} style={{ width: '100%' }} />
      </FormField>
      <FormField
        name={['settings', 'masterdnsMaxSessions']}
        label={t('pages.inbounds.form.dnstunnelMasterdnsMaxSessions')}
        tooltip={t('pages.inbounds.form.dnstunnelMasterdnsMaxSessionsHint')}
      >
        <InputNumber min={0} max={255} style={{ width: '100%' }} />
      </FormField>
      <FormField
        name={['settings', 'maxStreams']}
        label={t('pages.inbounds.form.dnstunnelMaxStreams')}
      >
        <InputNumber min={0} style={{ width: '100%' }} />
      </FormField>
    </>
  );
}
