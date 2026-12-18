import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { useWatch } from 'react-hook-form';
import { Alert, Button, Divider, Input, InputNumber, Select, Space, Switch } from 'antd';

import { FormField } from '@/components/form/rhf';
import { selectTagRender } from '@/components/form';
import { HttpUtil } from '@/utils';

interface Ikev2Status {
  installed: boolean;
  version?: string;
  serviceActive: boolean;
  unit?: string;
  sessions?: number;
  clients?: number;
  error?: string;
}

type Ikev2ServiceAction = 'start' | 'stop' | 'restart' | 'reload';

function Ikev2StatusBanner() {
  const { t } = useTranslation();
  const [busy, setBusy] = useState<Ikev2ServiceAction | 'refresh' | null>(null);
  const statusQuery = useQuery({
    queryKey: ['ikev2Status'],
    queryFn: async () => {
      const msg = await HttpUtil.get<Ikev2Status>('/panel/api/inbounds/ikev2Status', undefined, {
        silent: true,
      });
      if (!msg?.success || !msg.obj) throw new Error(msg?.msg || 'ikev2 status failed');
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

  async function runAction(action: Ikev2ServiceAction) {
    setBusy(action);
    try {
      await HttpUtil.post(`/panel/api/inbounds/ikev2Service/${action}`);
      await statusQuery.refetch();
    } finally {
      setBusy(null);
    }
  }

  const installed = status?.installed === true;
  const controlsDisabled = !installed || busy !== null;
  const summary = status
    ? [
        status.version,
        status.serviceActive
          ? t('pages.inbounds.form.ikev2ServiceActive')
          : t('pages.inbounds.form.ikev2ServiceInactive'),
        status.clients != null
          ? t('pages.inbounds.form.ikev2Clients', { count: status.clients })
          : null,
        status.sessions != null
          ? t('pages.inbounds.form.ikev2Sessions', { count: status.sessions })
          : null,
      ]
        .filter(Boolean)
        .join(' · ')
    : '';

  return (
    <Alert
      type={
        failed || (status && !installed) ? 'warning' : status?.serviceActive ? 'success' : 'info'
      }
      showIcon
      style={{ marginBottom: 16 }}
      title={t('pages.inbounds.form.ikev2Status')}
      description={
        <>
          <div>
            {failed
              ? t('pages.inbounds.form.ikev2StatusFailed')
              : status && !installed
                ? t('pages.inbounds.form.ikev2NotInstalled')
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
              {t('pages.inbounds.form.ikev2Reload')}
            </Button>
            <Button
              size="small"
              disabled={controlsDisabled}
              loading={busy === 'restart'}
              onClick={() => void runAction('restart')}
            >
              {t('pages.inbounds.form.ikev2Restart')}
            </Button>
            <Button
              size="small"
              disabled={controlsDisabled}
              loading={busy === 'start'}
              onClick={() => void runAction('start')}
            >
              {t('pages.inbounds.form.ikev2Start')}
            </Button>
            <Button
              size="small"
              disabled={controlsDisabled}
              loading={busy === 'stop'}
              onClick={() => void runAction('stop')}
            >
              {t('pages.inbounds.form.ikev2Stop')}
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

export default function Ikev2Fields() {
  const { t } = useTranslation();
  const tunnelMode = useWatch({ name: 'settings.tunnelMode' }) as string | undefined;
  return (
    <>
      <Ikev2StatusBanner />
      <Divider titlePlacement="start">{t('pages.inbounds.form.ikev2Connection')}</Divider>
      <FormField
        name={['settings', 'serverAddress']}
        label={t('pages.inbounds.form.ikev2ServerAddress')}
        tooltip={t('pages.inbounds.form.ikev2ServerAddressHint')}
      >
        <Input placeholder="vpn.example.com" />
      </FormField>
      <FormField
        name={['settings', 'listenAddress']}
        label={t('pages.inbounds.form.ikev2ListenAddress')}
      >
        <Input placeholder="%any" />
      </FormField>
      <FormField name={['settings', 'poolCIDR']} label={t('pages.inbounds.form.ikev2PoolCidr')}>
        <Input placeholder="10.10.10.0/24" />
      </FormField>
      <FormField name={['settings', 'dnsServers']} label={t('pages.inbounds.form.ikev2DnsServers')}>
        <Select
          mode="tags"
          tagRender={selectTagRender}
          tokenSeparators={[',', ' ']}
          open={false}
          placeholder="1.1.1.1, 8.8.8.8"
        />
      </FormField>
      <FormField name={['settings', 'eapMethod']} label={t('pages.inbounds.form.ikev2EapMethod')}>
        <Select
          options={[
            { value: 'eap-mschapv2', label: 'EAP-MSCHAPv2' },
            { value: 'eap-md5', label: 'EAP-MD5' },
            { value: 'eap-tls', label: 'EAP-TLS' },
          ]}
        />
      </FormField>
      <FormField
        name={['settings', 'maxSessionsPerUser']}
        label={t('pages.inbounds.form.ikev2MaxSessions')}
      >
        <InputNumber min={0} style={{ width: '100%' }} />
      </FormField>
      <FormField name={['settings', 'clientMtu']} label={t('pages.inbounds.form.ikev2ClientMtu')}>
        <InputNumber min={576} max={9000} style={{ width: '100%' }} />
      </FormField>
      <FormField name={['settings', 'mssClamp']} label={t('pages.inbounds.form.ikev2MssClamp')}>
        <InputNumber min={0} max={9000} style={{ width: '100%' }} />
      </FormField>

      <Divider titlePlacement="start">{t('pages.inbounds.form.ikev2Crypto')}</Divider>
      <FormField
        name={['settings', 'ikeProposals']}
        label={t('pages.inbounds.form.ikev2IkeProposals')}
        tooltip={t('pages.inbounds.form.ikev2ProposalsHint')}
      >
        <Input.TextArea autoSize={{ minRows: 2, maxRows: 4 }} />
      </FormField>
      <FormField
        name={['settings', 'espProposals']}
        label={t('pages.inbounds.form.ikev2EspProposals')}
        tooltip={t('pages.inbounds.form.ikev2ProposalsHint')}
      >
        <Input.TextArea autoSize={{ minRows: 2, maxRows: 4 }} />
      </FormField>

      <Divider titlePlacement="start">{t('pages.inbounds.form.ikev2Behavior')}</Divider>
      <FormField
        name={['settings', 'fragmentation']}
        label={t('pages.inbounds.form.ikev2Fragmentation')}
        valueProp="checked"
      >
        <Switch />
      </FormField>
      <FormField
        name={['settings', 'mobike']}
        label={t('pages.inbounds.form.ikev2Mobike')}
        valueProp="checked"
      >
        <Switch />
      </FormField>
      <FormField
        name={['settings', 'forceUdpEncap']}
        label={t('pages.inbounds.form.ikev2ForceUdpEncap')}
        valueProp="checked"
      >
        <Switch />
      </FormField>
      <FormField name={['settings', 'dpdDelay']} label={t('pages.inbounds.form.ikev2DpdDelay')}>
        <Input placeholder="30s" />
      </FormField>
      <FormField name={['settings', 'dpdTimeout']} label={t('pages.inbounds.form.ikev2DpdTimeout')}>
        <Input placeholder="120s" />
      </FormField>
      <FormField name={['settings', 'ikeRekeyTime']} label={t('pages.inbounds.form.ikev2IkeRekey')}>
        <Input placeholder="4h" />
      </FormField>
      <FormField
        name={['settings', 'childRekeyTime']}
        label={t('pages.inbounds.form.ikev2ChildRekey')}
      >
        <Input placeholder="1h" />
      </FormField>

      <Divider titlePlacement="start">{t('pages.inbounds.form.ikev2Tunnel')}</Divider>
      <FormField name={['settings', 'tunnelMode']} label={t('pages.inbounds.form.ikev2TunnelMode')}>
        <Select
          options={[
            { value: 'full', label: t('pages.inbounds.form.ikev2TunnelFull') },
            { value: 'split', label: t('pages.inbounds.form.ikev2TunnelSplit') },
          ]}
        />
      </FormField>
      {tunnelMode === 'split' && (
        <FormField
          name={['settings', 'splitNetworks']}
          label={t('pages.inbounds.form.ikev2SplitNetworks')}
          tooltip={t('pages.inbounds.form.ikev2SplitNetworksHint')}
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
