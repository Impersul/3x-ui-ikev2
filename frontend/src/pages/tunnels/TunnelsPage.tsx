import { useEffect, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import {
  Alert,
  Badge,
  Button,
  Card,
  Col,
  ConfigProvider,
  Empty,
  Input,
  Layout,
  Modal,
  Result,
  Row,
  Select,
  Space,
  Spin,
  Table,
  Tag,
  Typography,
  message,
} from 'antd';
import {
  CopyOutlined,
  DeleteOutlined,
  EditOutlined,
  FileTextOutlined,
  ImportOutlined,
  PlayCircleOutlined,
  PlusOutlined,
  PoweroffOutlined,
  ReloadOutlined,
  ShareAltOutlined,
  ThunderboltOutlined,
} from '@ant-design/icons';

import { useTheme } from '@/hooks/useTheme';
import AppSidebar from '@/layouts/AppSidebar';
import { setMessageInstance } from '@/utils/messageBus';
import {
  fetchPairingCode,
  fetchTunnelLogs,
  importPairingPreview,
  startCheck,
  stopCheck,
  useCheckStateQuery,
  useTunnelEnvQuery,
  useTunnelMutations,
  useTunnelsQuery,
  type TunnelRecord,
  type TunnelSpec,
} from '@/api/queries/useTunnelsQuery';
import TunnelFormModal, { defaultSpec } from './TunnelFormModal';
import GooseSection from './GooseSection';
import ExtTunnelSection from './ExtTunnelSection';
import VlessReverseSection from './VlessReverseSection';
import NipoSection from './NipoSection';
import XdriveSection from './XdriveSection';

const STATE_COLORS: Record<string, string> = {
  healthy: 'success',
  degraded: 'warning',
  down: 'error',
  starting: 'processing',
  unknown: 'default',
};

export default function TunnelsPage() {
  const { t } = useTranslation();
  const { isDark, isUltra, antdThemeConfig } = useTheme();
  const [modal, modalContextHolder] = Modal.useModal();
  const [messageApi, messageContextHolder] = message.useMessage();
  useEffect(() => {
    setMessageInstance(messageApi);
  }, [messageApi]);

  const { tunnels, loading, fetched, fetchError, refetch } = useTunnelsQuery();
  const { data: env } = useTunnelEnvQuery();
  const { create, update, remove, service } = useTunnelMutations();

  const [formOpen, setFormOpen] = useState(false);
  const [formNonce, setFormNonce] = useState(0);
  const [editing, setEditing] = useState<TunnelRecord | null>(null);
  const [formSpec, setFormSpec] = useState<TunnelSpec | null>(null);
  const [formKey, setFormKey] = useState('');
  const [saving, setSaving] = useState(false);
  const [busy, setBusy] = useState('');
  const [pairingCode, setPairingCode] = useState('');
  const [importOpen, setImportOpen] = useState(false);
  const [importCode, setImportCode] = useState('');
  const [importName, setImportName] = useState('tunnel-1');
  const [logs, setLogs] = useState('');
  const [checkOpen, setCheckOpen] = useState(false);
  const [checkRole, setCheckRole] = useState('iran');
  const [checkThisIp, setCheckThisIp] = useState('');
  const [checkPeerIp, setCheckPeerIp] = useState('');
  const [checkJoin, setCheckJoin] = useState('');
  const [checkPreset, setCheckPreset] = useState('quick');
  const { data: checkState } = useCheckStateQuery(checkOpen);

  const pageClass = useMemo(() => {
    const classes = ['tunnels-page'];
    if (isDark) classes.push('is-dark');
    if (isUltra) classes.push('is-ultra');
    return classes.join(' ');
  }, [isDark, isUltra]);

  const openCreate = () => {
    setEditing(null);
    setFormSpec(defaultSpec());
    setFormKey('');
    setFormNonce((n) => n + 1);
    setFormOpen(true);
  };
  const openEdit = (tunnel: TunnelRecord) => {
    setEditing(tunnel);
    setFormSpec(tunnel.spec);
    setFormKey('');
    setFormNonce((n) => n + 1);
    setFormOpen(true);
  };
  const onSave = async (spec: TunnelSpec, key: string) => {
    setSaving(true);
    try {
      const msg = editing
        ? await update({ id: editing.id, spec, key: key || undefined })
        : await create({ spec, key: key || undefined });
      if (msg?.success) {
        setFormOpen(false);
        messageApi.success(t(editing ? 'pages.tunnels.toasts.update' : 'pages.tunnels.toasts.add'));
        if (!editing) {
          const createdId = (msg.obj as TunnelRecord | undefined)?.id;
          if (createdId) {
            const code = await fetchPairingCode(createdId).catch(() => '');
            if (code) setPairingCode(code);
          }
        }
      }
    } finally {
      setSaving(false);
    }
  };
  const onService = async (tunnel: TunnelRecord, action: string) => {
    setBusy(`${tunnel.id}-${action}`);
    try {
      const msg = await service({ id: tunnel.id, action });
      if (msg?.success) refetch();
    } finally {
      setBusy('');
    }
  };
  const onDelete = (tunnel: TunnelRecord) => {
    modal.confirm({
      title: t('pages.tunnels.deleteConfirm', { name: tunnel.name }),
      okText: t('delete'),
      okType: 'danger',
      cancelText: t('cancel'),
      onOk: async () => {
        const msg = await remove(tunnel.id);
        if (msg?.success) messageApi.success(t('pages.tunnels.toasts.delete'));
      },
    });
  };
  const showPairing = async (tunnel: TunnelRecord) => {
    try {
      setPairingCode(await fetchPairingCode(tunnel.id));
    } catch (err) {
      messageApi.error(err instanceof Error ? err.message : t('somethingWentWrong'));
    }
  };
  const showLogs = async (tunnel: TunnelRecord) => {
    try {
      setLogs(await fetchTunnelLogs(tunnel.id));
    } catch (err) {
      messageApi.error(err instanceof Error ? err.message : t('somethingWentWrong'));
    }
  };
  const onImport = async () => {
    try {
      const preview = await importPairingPreview(
        importCode.trim(),
        importName.trim() || 'tunnel-1',
      );
      setImportOpen(false);
      setImportCode('');
      setEditing(null);
      setFormSpec(preview.spec);
      setFormKey(preview.key);
      setFormNonce((n) => n + 1);
      setFormOpen(true);
    } catch (err) {
      messageApi.error(err instanceof Error ? err.message : t('somethingWentWrong'));
    }
  };
  const onStartCheck = async () => {
    const payload = checkJoin.trim()
      ? { joinCode: checkJoin.trim(), thisIp: checkThisIp.trim() }
      : {
          role: checkRole,
          thisIp: checkThisIp.trim(),
          peerIp: checkPeerIp.trim(),
          preset: checkPreset,
        };
    const msg = await startCheck(payload);
    if (msg?.success) messageApi.success(t('pages.tunnels.checkStarted'));
  };
  const createFromResult = (transport: string) => {
    const spec = defaultSpec();
    spec.carriers = [{ transport, port: 8443, enabled: true }];
    setCheckOpen(false);
    setEditing(null);
    setFormSpec(spec);
    setFormKey('');
    setFormNonce((n) => n + 1);
    setFormOpen(true);
  };
  const copy = async (text: string) => {
    await navigator.clipboard.writeText(text);
    messageApi.success(t('pages.tunnels.copied'));
  };

  return (
    <ConfigProvider theme={antdThemeConfig}>
      {messageContextHolder}
      {modalContextHolder}
      <Layout className={pageClass}>
        <AppSidebar />
        <Layout className="content-shell">
          <Layout.Content id="content-layout" className="content-area">
            <Spin aria-live="off" spinning={!fetched} delay={200} size="large">
              {!fetched ? (
                <div className="loading-spacer" />
              ) : fetchError ? (
                <Result
                  status="error"
                  title={t('somethingWentWrong')}
                  subTitle={fetchError}
                  extra={
                    <Button type="primary" loading={loading} onClick={() => refetch()}>
                      {t('refresh')}
                    </Button>
                  }
                />
              ) : (
                <Space direction="vertical" size="middle" style={{ width: '100%' }}>
                  {env && !env.installed && (
                    <Alert type="warning" showIcon message={t('pages.tunnels.notInstalled')} />
                  )}
                  {env?.installed && (
                    <Typography.Text type="secondary">
                      {t('pages.tunnels.installedVersion', { version: env.version || env.pinned })}
                    </Typography.Text>
                  )}
                  <Space wrap>
                    <Button type="primary" icon={<PlusOutlined aria-hidden />} onClick={openCreate}>
                      {t('pages.tunnels.create')}
                    </Button>
                    <Button
                      icon={<ImportOutlined aria-hidden />}
                      onClick={() => setImportOpen(true)}
                    >
                      {t('pages.tunnels.import')}
                    </Button>
                    <Button
                      icon={<ThunderboltOutlined aria-hidden />}
                      onClick={() => setCheckOpen(true)}
                    >
                      {t('pages.tunnels.testTransports')}
                    </Button>
                    <Button
                      icon={<ReloadOutlined aria-hidden />}
                      loading={loading}
                      onClick={() => refetch()}
                    >
                      {t('refresh')}
                    </Button>
                  </Space>

                  {tunnels.length === 0 ? (
                    <Card>
                      <Empty description={t('pages.tunnels.empty')} />
                    </Card>
                  ) : (
                    <Row gutter={[16, 16]}>
                      {tunnels.map((tunnel) => (
                        <Col key={tunnel.id} xs={24} lg={12}>
                          <Card
                            title={
                              <Space>
                                <Badge status={tunnel.status?.connected ? 'success' : 'default'} />
                                {tunnel.name}
                                <Tag>
                                  {tunnel.spec.role === 'iran'
                                    ? t('pages.tunnels.roleIran')
                                    : t('pages.tunnels.roleForeign')}
                                </Tag>
                                <Tag>{tunnel.spec.direction}</Tag>
                                <Tag>{tunnel.status?.service ?? 'unknown'}</Tag>
                              </Space>
                            }
                            extra={
                              <Space>
                                <Button
                                  size="small"
                                  icon={<EditOutlined aria-hidden />}
                                  onClick={() => openEdit(tunnel)}
                                />
                                <Button
                                  size="small"
                                  danger
                                  icon={<DeleteOutlined aria-hidden />}
                                  onClick={() => onDelete(tunnel)}
                                />
                              </Space>
                            }
                          >
                            <Space direction="vertical" style={{ width: '100%' }}>
                              <Typography.Text type="secondary">
                                {t('pages.tunnels.summaryLine', {
                                  sessions: tunnel.status?.sessions ?? 0,
                                  ping: tunnel.status?.rttMs
                                    ? `${Math.round(tunnel.status.rttMs)} ms`
                                    : '—',
                                  switches: tunnel.status?.switches ?? 0,
                                })}
                              </Typography.Text>
                              {(tunnel.status?.carriers ?? []).map((carrier, i) => (
                                <Space key={i} wrap>
                                  <Badge
                                    status={(STATE_COLORS[carrier.state] ?? 'default') as 'success'}
                                  />
                                  <Typography.Text strong>
                                    {carrier.transport.toUpperCase()}
                                  </Typography.Text>
                                  <Typography.Text type="secondary">
                                    :{carrier.port}
                                  </Typography.Text>
                                  <Tag color={STATE_COLORS[carrier.state]}>
                                    {t(`pages.tunnels.state.${carrier.state}`)}
                                  </Tag>
                                  {carrier.active && (
                                    <Tag color="blue">{t('pages.tunnels.active')}</Tag>
                                  )}
                                  {carrier.capacityMbps ? (
                                    <Typography.Text type="secondary">
                                      {carrier.capacityMbps.toFixed(1)} Mbit/s
                                    </Typography.Text>
                                  ) : null}
                                  {carrier.reason && (
                                    <Typography.Text type="secondary">
                                      {carrier.reason}
                                    </Typography.Text>
                                  )}
                                </Space>
                              ))}
                              {(tunnel.spec.forwards ?? []).length > 0 && (
                                <Typography.Text type="secondary">
                                  {(tunnel.spec.forwards ?? [])
                                    .map((f) => `${f.listen} → ${f.target} (${f.protocol})`)
                                    .join('  ·  ')}
                                </Typography.Text>
                              )}
                              {tunnel.status?.error && (
                                <Alert type="warning" showIcon message={tunnel.status.error} />
                              )}
                              <Space wrap>
                                <Button
                                  size="small"
                                  icon={<PlayCircleOutlined aria-hidden />}
                                  loading={busy === `${tunnel.id}-start`}
                                  onClick={() => onService(tunnel, 'start')}
                                >
                                  {t('pages.tunnels.start')}
                                </Button>
                                <Button
                                  size="small"
                                  icon={<PoweroffOutlined aria-hidden />}
                                  loading={busy === `${tunnel.id}-stop`}
                                  onClick={() => onService(tunnel, 'stop')}
                                >
                                  {t('pages.tunnels.stop')}
                                </Button>
                                <Button
                                  size="small"
                                  icon={<ReloadOutlined aria-hidden />}
                                  loading={busy === `${tunnel.id}-restart`}
                                  onClick={() => onService(tunnel, 'restart')}
                                >
                                  {t('pages.tunnels.restart')}
                                </Button>
                                <Button
                                  size="small"
                                  icon={<ShareAltOutlined aria-hidden />}
                                  onClick={() => showPairing(tunnel)}
                                >
                                  {t('pages.tunnels.pairing')}
                                </Button>
                                <Button
                                  size="small"
                                  icon={<FileTextOutlined aria-hidden />}
                                  onClick={() => showLogs(tunnel)}
                                >
                                  {t('pages.tunnels.logs')}
                                </Button>
                              </Space>
                            </Space>
                          </Card>
                        </Col>
                      ))}
                    </Row>
                  )}
                  <GooseSection />
                  <ExtTunnelSection kind="wattunnel" />
                  <ExtTunnelSection kind="rakhsh" />
                  <VlessReverseSection />
                  <NipoSection />
                  <XdriveSection />
                </Space>
              )}
            </Spin>
          </Layout.Content>
        </Layout>

        <TunnelFormModal
          key={formNonce}
          open={formOpen}
          initial={formSpec}
          initialKey={formKey}
          saving={saving}
          onCancel={() => setFormOpen(false)}
          onSave={onSave}
        />

        <Modal
          open={!!pairingCode}
          title={t('pages.tunnels.pairingTitle')}
          footer={[
            <Button
              key="copy"
              type="primary"
              icon={<CopyOutlined aria-hidden />}
              onClick={() => copy(pairingCode)}
            >
              {t('pages.tunnels.copy')}
            </Button>,
            <Button key="close" onClick={() => setPairingCode('')}>
              {t('close')}
            </Button>,
          ]}
          onCancel={() => setPairingCode('')}
        >
          <Alert
            type="warning"
            showIcon
            message={t('pages.tunnels.pairingWarning')}
            style={{ marginBottom: 12 }}
          />
          <Input.TextArea
            aria-label={t('pages.tunnels.name')}
            value={pairingCode}
            readOnly
            rows={4}
          />
        </Modal>

        <Modal
          open={importOpen}
          title={t('pages.tunnels.importTitle')}
          okText={t('pages.tunnels.import')}
          cancelText={t('cancel')}
          onCancel={() => setImportOpen(false)}
          onOk={onImport}
        >
          <Space direction="vertical" style={{ width: '100%' }}>
            <Input
              aria-label={t('pages.tunnels.name')}
              value={importName}
              placeholder={t('pages.tunnels.name')}
              onChange={(e) => setImportName(e.target.value)}
            />
            <Input.TextArea
              aria-label="ezt1-..."
              value={importCode}
              rows={4}
              placeholder="ezt1-..."
              onChange={(e) => setImportCode(e.target.value)}
            />
          </Space>
        </Modal>

        <Modal
          open={!!logs}
          title={t('pages.tunnels.logs')}
          width={860}
          footer={null}
          onCancel={() => setLogs('')}
        >
          <pre style={{ maxHeight: 480, overflow: 'auto', whiteSpace: 'pre-wrap' }}>{logs}</pre>
        </Modal>

        <Modal
          open={checkOpen}
          title={t('pages.tunnels.testTransports')}
          width={760}
          footer={null}
          onCancel={() => setCheckOpen(false)}
        >
          <Space direction="vertical" size="middle" style={{ width: '100%' }}>
            <Typography.Text type="secondary">{t('pages.tunnels.checkHint')}</Typography.Text>
            <Space wrap>
              <Select
                aria-label={t('pages.tunnels.name')}
                value={checkRole}
                style={{ width: 190 }}
                onChange={setCheckRole}
                options={[
                  { value: 'iran', label: t('pages.tunnels.roleIran') },
                  { value: 'foreign', label: t('pages.tunnels.roleForeign') },
                ]}
              />
              <Select
                aria-label={t('pages.tunnels.name')}
                value={checkPreset}
                style={{ width: 150 }}
                onChange={setCheckPreset}
                options={[
                  { value: 'quick', label: t('pages.tunnels.presetQuick') },
                  { value: 'standard', label: t('pages.tunnels.presetStandard') },
                  { value: 'thorough', label: t('pages.tunnels.presetThorough') },
                ]}
              />
            </Space>
            <Input
              aria-label={t('pages.tunnels.thisIp')}
              value={checkThisIp}
              placeholder={t('pages.tunnels.thisIp')}
              onChange={(e) => setCheckThisIp(e.target.value)}
            />
            <Input
              aria-label={t('pages.tunnels.peerIp')}
              value={checkPeerIp}
              placeholder={t('pages.tunnels.peerIp')}
              onChange={(e) => setCheckPeerIp(e.target.value)}
            />
            <Input.TextArea
              aria-label={t('pages.tunnels.joinCodePlaceholder')}
              value={checkJoin}
              rows={2}
              placeholder={t('pages.tunnels.joinCodePlaceholder')}
              onChange={(e) => setCheckJoin(e.target.value)}
            />
            <Space>
              <Button type="primary" loading={checkState?.running} onClick={onStartCheck}>
                {checkJoin.trim() ? t('pages.tunnels.joinCheck') : t('pages.tunnels.startCheck')}
              </Button>
              {checkState?.running && (
                <Button danger onClick={() => stopCheck()}>
                  {t('pages.tunnels.stop')}
                </Button>
              )}
            </Space>
            {checkState?.joinCode && (
              <Alert
                type="info"
                showIcon
                message={t('pages.tunnels.checkCodeTitle')}
                description={
                  <Space direction="vertical" style={{ width: '100%' }}>
                    <Input.TextArea
                      aria-label={t('pages.tunnels.name')}
                      value={checkState.joinCode}
                      readOnly
                      rows={3}
                    />
                    <Button
                      size="small"
                      icon={<CopyOutlined aria-hidden />}
                      onClick={() => copy(checkState.joinCode ?? '')}
                    >
                      {t('pages.tunnels.copy')}
                    </Button>
                  </Space>
                }
              />
            )}
            {checkState?.running && (
              <Typography.Text type="secondary">
                {checkState.progress || t('pages.tunnels.checkRunning')}
              </Typography.Text>
            )}
            {checkState?.error && <Alert type="error" showIcon message={checkState.error} />}
            {(checkState?.results ?? []).length > 0 && (
              <Table
                size="small"
                pagination={false}
                rowKey={(r) => `${r.transport}-${r.direction ?? ''}`}
                dataSource={checkState?.results ?? []}
                columns={[
                  { title: t('pages.tunnels.transport'), dataIndex: 'transport' },
                  { title: t('pages.tunnels.direction'), dataIndex: 'direction' },
                  {
                    title: t('pages.tunnels.works'),
                    render: (_, r) =>
                      r.works ? (
                        <Tag color="success">{t('pages.tunnels.yes')}</Tag>
                      ) : (
                        <Tag color="error">{t('pages.tunnels.no')}</Tag>
                      ),
                  },
                  {
                    title: t('pages.tunnels.ping'),
                    render: (_, r) => (r.pingMs ? `${Math.round(r.pingMs)} ms` : '—'),
                  },
                  {
                    title: t('pages.tunnels.speed'),
                    render: (_, r) =>
                      r.downMbps || r.upMbps
                        ? `${(r.downMbps ?? 0).toFixed(1)} / ${(r.upMbps ?? 0).toFixed(1)} Mbit/s`
                        : '—',
                  },
                  {
                    title: '',
                    render: (_, r) =>
                      r.works ? (
                        <Button
                          size="small"
                          type="link"
                          onClick={() => createFromResult(r.transport)}
                        >
                          {t('pages.tunnels.createFromResult')}
                        </Button>
                      ) : null,
                  },
                ]}
              />
            )}
          </Space>
        </Modal>
      </Layout>
    </ConfigProvider>
  );
}
