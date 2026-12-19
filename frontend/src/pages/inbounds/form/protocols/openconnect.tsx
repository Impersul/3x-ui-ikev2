import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { useWatch } from 'react-hook-form';
import { Alert, Button, Divider, Input, InputNumber, Select, Space, Switch } from 'antd';

import { FormField } from '@/components/form/rhf';
import { selectTagRender } from '@/components/form';
import { HttpUtil } from '@/utils';

interface OpenconnectStatus {
  installed: boolean;
  version?: string;
  serviceActive?: boolean;
  serviceState?: string;
  unit?: string;
  sessions?: number;
  clients?: number;
  error?: string;
}

type OpenconnectServiceAction = 'start' | 'stop' | 'restart' | 'reload';

function OpenconnectStatusBanner() {
  const { t } = useTranslation();
  const [busy, setBusy] = useState<OpenconnectServiceAction | 'refresh' | null>(null);
  const statusQuery = useQuery({
    queryKey: ['openconnectStatus'],
    queryFn: async () => {
      const msg = await HttpUtil.get<OpenconnectStatus>(
        '/panel/api/inbounds/openconnectStatus',
        undefined,
        {
          silent: true,
        },
      );
      if (!msg?.success || !msg.obj) throw new Error(msg?.msg || 'openconnect status failed');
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

  async function runAction(action: OpenconnectServiceAction) {
    setBusy(action);
    try {
      await HttpUtil.post(`/panel/api/inbounds/openconnectService/${action}`);
      await statusQuery.refetch();
    } finally {
      setBusy(null);
    }
  }

  const installed = status?.installed === true;
  const serviceActive = status?.serviceActive ?? status?.serviceState === 'active';
  const controlsDisabled = !installed || busy !== null;
  const summary = status
    ? [
        status.version,
        serviceActive
          ? t('pages.inbounds.form.openconnectServiceActive')
          : t('pages.inbounds.form.openconnectServiceInactive'),
        status.clients != null
          ? t('pages.inbounds.form.openconnectClients', { count: status.clients })
          : null,
        status.sessions != null
          ? t('pages.inbounds.form.openconnectSessions', { count: status.sessions })
          : null,
      ]
        .filter(Boolean)
        .join(' · ')
    : '';

  return (
    <Alert
      type={failed || (status && !installed) ? 'warning' : serviceActive ? 'success' : 'info'}
      showIcon
      style={{ marginBottom: 16 }}
      title={t('pages.inbounds.form.openconnectStatus')}
      description={
        <>
          <div>
            {failed
              ? t('pages.inbounds.form.openconnectStatusFailed')
              : status && !installed
                ? t('pages.inbounds.form.openconnectNotInstalled')
                : summary}
            {status?.error ? ` (${status.error})` : ''}
          </div>
          <Space wrap style={{ marginTop: 8 }}>
            <Button
              size="small"
              disabled={controlsDisabled}
              loading={busy === 'reload'}
              onClick={() => void runAction('reload')}
            >
              {t('pages.inbounds.form.openconnectReload')}
            </Button>
            <Button
              size="small"
              disabled={controlsDisabled}
              loading={busy === 'restart'}
              onClick={() => void runAction('restart')}
            >
              {t('pages.inbounds.form.openconnectRestart')}
            </Button>
            <Button
              size="small"
              disabled={controlsDisabled}
              loading={busy === 'start'}
              onClick={() => void runAction('start')}
            >
              {t('pages.inbounds.form.openconnectStart')}
            </Button>
            <Button
              size="small"
              disabled={controlsDisabled}
              loading={busy === 'stop'}
              onClick={() => void runAction('stop')}
            >
              {t('pages.inbounds.form.openconnectStop')}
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

export default function OpenconnectFields() {
  const { t } = useTranslation();
  const tunnelMode = useWatch({ name: 'settings.tunnelMode' }) as string | undefined;
  const certMode = useWatch({ name: 'settings.certMode' }) as string | undefined;
  return (
    <>
      <OpenconnectStatusBanner />
      <Divider titlePlacement="start">{t('pages.inbounds.form.openconnectConnection')}</Divider>
      <FormField
        name={['settings', 'serverAddress']}
        label={t('pages.inbounds.form.openconnectServerAddress')}
        tooltip={t('pages.inbounds.form.openconnectServerAddressHint')}
      >
        <Input placeholder="vpn.example.com" />
      </FormField>
      <FormField
        name={['settings', 'listenAddress']}
        label={t('pages.inbounds.form.openconnectListenAddress')}
        tooltip={t('pages.inbounds.form.openconnectListenAddressHint')}
      >
        <Input placeholder="0.0.0.0" />
      </FormField>
      <FormField
        name={['settings', 'dtls']}
        label={t('pages.inbounds.form.openconnectDtls')}
        tooltip={t('pages.inbounds.form.openconnectDtlsHint')}
        valueProp="checked"
      >
        <Switch />
      </FormField>
      <FormField
        name={['settings', 'poolCIDR']}
        label={t('pages.inbounds.form.openconnectPoolCidr')}
      >
        <Input placeholder="10.9.0.0/24" />
      </FormField>
      <FormField
        name={['settings', 'dnsServers']}
        label={t('pages.inbounds.form.openconnectDnsServers')}
      >
        <Select
          mode="tags"
          tagRender={selectTagRender}
          tokenSeparators={[',', ' ']}
          open={false}
          placeholder="1.1.1.1, 8.8.8.8"
        />
      </FormField>

      <Divider titlePlacement="start">{t('pages.inbounds.form.openconnectCertificate')}</Divider>
      <FormField
        name={['settings', 'certMode']}
        label={t('pages.inbounds.form.openconnectCertMode')}
        tooltip={t('pages.inbounds.form.openconnectCertModeHint')}
      >
        <Select
          options={[
            { value: 'auto', label: t('pages.inbounds.form.openconnectCertAuto') },
            { value: 'custom', label: t('pages.inbounds.form.openconnectCertCustom') },
          ]}
        />
      </FormField>
      {certMode === 'custom' && (
        <>
          <FormField
            name={['settings', 'certFile']}
            label={t('pages.inbounds.form.openconnectCertFile')}
          >
            <Input placeholder="/etc/letsencrypt/live/vpn.example.com/fullchain.pem" />
          </FormField>
          <FormField
            name={['settings', 'keyFile']}
            label={t('pages.inbounds.form.openconnectKeyFile')}
          >
            <Input placeholder="/etc/letsencrypt/live/vpn.example.com/privkey.pem" />
          </FormField>
          <FormField
            name={['settings', 'caCertFile']}
            label={t('pages.inbounds.form.openconnectCaCertFile')}
          >
            <Input placeholder="/etc/letsencrypt/live/vpn.example.com/chain.pem" />
          </FormField>
        </>
      )}

      <Divider titlePlacement="start">{t('pages.inbounds.form.openconnectBehavior')}</Divider>
      <FormField
        name={['settings', 'maxSessionsPerUser']}
        label={t('pages.inbounds.form.openconnectMaxSessions')}
      >
        <InputNumber min={0} style={{ width: '100%' }} />
      </FormField>
      <FormField
        name={['settings', 'mtu']}
        label={t('pages.inbounds.form.openconnectMtu')}
        tooltip={t('pages.inbounds.form.openconnectMtuHint')}
      >
        <InputNumber min={0} style={{ width: '100%' }} />
      </FormField>
      <FormField
        name={['settings', 'keepalive']}
        label={t('pages.inbounds.form.openconnectKeepalive')}
      >
        <InputNumber min={0} style={{ width: '100%' }} />
      </FormField>
      <FormField name={['settings', 'dpd']} label={t('pages.inbounds.form.openconnectDpd')}>
        <InputNumber min={0} style={{ width: '100%' }} />
      </FormField>
      <FormField name={['settings', 'banner']} label={t('pages.inbounds.form.openconnectBanner')}>
        <Input />
      </FormField>

      <Divider titlePlacement="start">{t('pages.inbounds.form.openconnectTunnel')}</Divider>
      <FormField
        name={['settings', 'tunnelMode']}
        label={t('pages.inbounds.form.openconnectTunnelMode')}
      >
        <Select
          options={[
            { value: 'full', label: t('pages.inbounds.form.openconnectTunnelFull') },
            { value: 'split', label: t('pages.inbounds.form.openconnectTunnelSplit') },
          ]}
        />
      </FormField>
      {tunnelMode === 'split' && (
        <FormField
          name={['settings', 'splitNetworks']}
          label={t('pages.inbounds.form.openconnectSplitNetworks')}
          tooltip={t('pages.inbounds.form.openconnectSplitNetworksHint')}
        >
          <Select
            mode="tags"
            tagRender={selectTagRender}
            tokenSeparators={[',', ' ']}
            open={false}
            placeholder="10.0.0.0/8, 192.168.0.0/16"
          />
        </FormField>
      )}
    </>
  );
}
