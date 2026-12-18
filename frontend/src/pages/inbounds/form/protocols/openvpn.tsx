import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { useWatch } from 'react-hook-form';
import { Alert, Button, Divider, Input, InputNumber, Select, Space, Switch } from 'antd';

import { FormField } from '@/components/form/rhf';
import { selectTagRender } from '@/components/form';
import { OPENVPN_AUTH_DIGESTS, OPENVPN_CIPHERS } from '@/schemas/protocols/inbound/openvpn';
import { HttpUtil } from '@/utils';

interface OpenvpnStatus {
  installed: boolean;
  version?: string;
  serviceActive?: boolean;
  serviceState?: string;
  unit?: string;
  sessions?: number;
  clients?: number;
  error?: string;
}

type OpenvpnServiceAction = 'start' | 'stop' | 'restart' | 'reload';

function OpenvpnStatusBanner() {
  const { t } = useTranslation();
  const [busy, setBusy] = useState<OpenvpnServiceAction | 'refresh' | null>(null);
  const statusQuery = useQuery({
    queryKey: ['openvpnStatus'],
    queryFn: async () => {
      const msg = await HttpUtil.get<OpenvpnStatus>(
        '/panel/api/inbounds/openvpnStatus',
        undefined,
        {
          silent: true,
        },
      );
      if (!msg?.success || !msg.obj) throw new Error(msg?.msg || 'openvpn status failed');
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

  async function runAction(action: OpenvpnServiceAction) {
    setBusy(action);
    try {
      await HttpUtil.post(`/panel/api/inbounds/openvpnService/${action}`);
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
          ? t('pages.inbounds.form.openvpnServiceActive')
          : t('pages.inbounds.form.openvpnServiceInactive'),
        status.clients != null
          ? t('pages.inbounds.form.openvpnClients', { count: status.clients })
          : null,
        status.sessions != null
          ? t('pages.inbounds.form.openvpnSessions', { count: status.sessions })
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
      title={t('pages.inbounds.form.openvpnStatus')}
      description={
        <>
          <div>
            {failed
              ? t('pages.inbounds.form.openvpnStatusFailed')
              : status && !installed
                ? t('pages.inbounds.form.openvpnNotInstalled')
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
              {t('pages.inbounds.form.openvpnReload')}
            </Button>
            <Button
              size="small"
              disabled={controlsDisabled}
              loading={busy === 'restart'}
              onClick={() => void runAction('restart')}
            >
              {t('pages.inbounds.form.openvpnRestart')}
            </Button>
            <Button
              size="small"
              disabled={controlsDisabled}
              loading={busy === 'start'}
              onClick={() => void runAction('start')}
            >
              {t('pages.inbounds.form.openvpnStart')}
            </Button>
            <Button
              size="small"
              disabled={controlsDisabled}
              loading={busy === 'stop'}
              onClick={() => void runAction('stop')}
            >
              {t('pages.inbounds.form.openvpnStop')}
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

export default function OpenvpnFields() {
  const { t } = useTranslation();
  const tunnelMode = useWatch({ name: 'settings.tunnelMode' }) as string | undefined;
  return (
    <>
      <OpenvpnStatusBanner />
      <Divider titlePlacement="start">{t('pages.inbounds.form.openvpnConnection')}</Divider>
      <FormField
        name={['settings', 'serverAddress']}
        label={t('pages.inbounds.form.openvpnServerAddress')}
        tooltip={t('pages.inbounds.form.openvpnServerAddressHint')}
      >
        <Input placeholder="vpn.example.com" />
      </FormField>
      <FormField
        name={['settings', 'listenAddress']}
        label={t('pages.inbounds.form.openvpnListenAddress')}
        tooltip={t('pages.inbounds.form.openvpnListenAddressHint')}
      >
        <Input placeholder="0.0.0.0" />
      </FormField>
      <FormField name={['settings', 'transport']} label={t('pages.inbounds.form.openvpnTransport')}>
        <Select
          options={[
            { value: 'tcp', label: 'TCP' },
            { value: 'udp', label: 'UDP' },
          ]}
        />
      </FormField>
      <FormField name={['settings', 'poolCIDR']} label={t('pages.inbounds.form.openvpnPoolCidr')}>
        <Input placeholder="10.8.0.0/24" />
      </FormField>
      <FormField
        name={['settings', 'dnsServers']}
        label={t('pages.inbounds.form.openvpnDnsServers')}
      >
        <Select
          mode="tags"
          tagRender={selectTagRender}
          tokenSeparators={[',', ' ']}
          open={false}
          placeholder="1.1.1.1, 8.8.8.8"
        />
      </FormField>

      <Divider titlePlacement="start">{t('pages.inbounds.form.openvpnCrypto')}</Divider>
      <FormField name={['settings', 'cipher']} label={t('pages.inbounds.form.openvpnCipher')}>
        <Select options={OPENVPN_CIPHERS.map((cipher) => ({ value: cipher, label: cipher }))} />
      </FormField>
      <FormField
        name={['settings', 'authDigest']}
        label={t('pages.inbounds.form.openvpnAuthDigest')}
      >
        <Select
          options={OPENVPN_AUTH_DIGESTS.map((digest) => ({ value: digest, label: digest }))}
        />
      </FormField>

      <Divider titlePlacement="start">{t('pages.inbounds.form.openvpnBehavior')}</Divider>
      <FormField
        name={['settings', 'duplicateCn']}
        label={t('pages.inbounds.form.openvpnDuplicateCn')}
        valueProp="checked"
      >
        <Switch />
      </FormField>
      <FormField
        name={['settings', 'maxSessionsPerUser']}
        label={t('pages.inbounds.form.openvpnMaxSessions')}
      >
        <InputNumber min={0} style={{ width: '100%' }} />
      </FormField>
      <FormField
        name={['settings', 'keepalivePing']}
        label={t('pages.inbounds.form.openvpnKeepalivePing')}
      >
        <InputNumber min={0} style={{ width: '100%' }} />
      </FormField>
      <FormField
        name={['settings', 'keepaliveTimeout']}
        label={t('pages.inbounds.form.openvpnKeepaliveTimeout')}
      >
        <InputNumber min={0} style={{ width: '100%' }} />
      </FormField>

      <Divider titlePlacement="start">{t('pages.inbounds.form.openvpnTunnel')}</Divider>
      <FormField
        name={['settings', 'tunnelMode']}
        label={t('pages.inbounds.form.openvpnTunnelMode')}
      >
        <Select
          options={[
            { value: 'full', label: t('pages.inbounds.form.openvpnTunnelFull') },
            { value: 'split', label: t('pages.inbounds.form.openvpnTunnelSplit') },
          ]}
        />
      </FormField>
      {tunnelMode === 'split' && (
        <FormField
          name={['settings', 'splitNetworks']}
          label={t('pages.inbounds.form.openvpnSplitNetworks')}
          tooltip={t('pages.inbounds.form.openvpnSplitNetworksHint')}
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
