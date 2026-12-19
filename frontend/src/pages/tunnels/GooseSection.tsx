import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import {
  Alert,
  Badge,
  Button,
  Card,
  Col,
  Divider,
  Empty,
  Input,
  InputNumber,
  Modal,
  Radio,
  Row,
  Select,
  Space,
  Tag,
  Typography,
  message,
} from 'antd';
import {
  CodeOutlined,
  CopyOutlined,
  DeleteOutlined,
  DownloadOutlined,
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

import { selectTagRender } from '@/components/form/SelectTag';
import {
  fetchGooseAppsScript,
  fetchGooseLogs,
  fetchGoosePairing,
  fetchGoosePCConfig,
  importGoosePreview,
  testGoose,
  useGooseEnvQuery,
  useGooseMutations,
  useGooseQuery,
  type GooseRecord,
  type GooseSpec,
} from '@/api/queries/useGooseQuery';

const SNI_OPTIONS = ['www.google.com', 'mail.google.com', 'accounts.google.com'];

function defaultSpec(): GooseSpec {
  return {
    name: 'goose-main',
    role: 'exit',
    publicAddress: '',
    serverPort: 8446,
    socksPort: 10808,
    forwardListen: 2089,
    forwardTarget: '127.0.0.1:2087',
    googleHost: '216.239.38.120',
    snis: [...SNI_OPTIONS],
    deployments: [{ id: '', account: 'acct-a' }],
    coalesceMs: 30,
    idleSlots: 2,
    upstreamProxy: '',
  };
}

export default function GooseSection() {
  const { t } = useTranslation();
  const [modal, modalContextHolder] = Modal.useModal();
  const [messageApi, messageContextHolder] = message.useMessage();
  const { profiles, refetch } = useGooseQuery();
  const { data: env } = useGooseEnvQuery();
  const { create, update, remove, service } = useGooseMutations();

  const [formOpen, setFormOpen] = useState(false);
  const [editing, setEditing] = useState<GooseRecord | null>(null);
  const [spec, setSpec] = useState<GooseSpec>(defaultSpec());
  const [key, setKey] = useState('');
  const [saving, setSaving] = useState(false);
  const [busy, setBusy] = useState('');
  const [pairingCode, setPairingCode] = useState('');
  const [appsScript, setAppsScript] = useState('');
  const [importOpen, setImportOpen] = useState(false);
  const [importCode, setImportCode] = useState('');
  const [importName, setImportName] = useState('goose-main');
  const [logs, setLogs] = useState('');
  const [pcProfile, setPcProfile] = useState<GooseRecord | null>(null);
  const [pcSocksPort, setPcSocksPort] = useState(1080);
  const [pcDeployments, setPcDeployments] = useState<{ id: string; account: string }[]>([
    { id: '', account: 'acct-a' },
  ]);
  const [pcConfig, setPcConfig] = useState('');
  const [pcBusy, setPcBusy] = useState(false);

  const patch = (p: Partial<GooseSpec>) => setSpec((s) => ({ ...s, ...p }));
  const deployments = spec.deployments ?? [];

  const openCreate = () => {
    setEditing(null);
    setSpec(defaultSpec());
    setKey('');
    setFormOpen(true);
  };
  const openEdit = (profile: GooseRecord) => {
    setEditing(profile);
    // Deployment IDs are masked in list views; empty = keep stored.
    setSpec({
      ...defaultSpec(),
      ...profile.spec,
      deployments: (profile.spec.deployments ?? []).map((d) => ({ id: '', account: d.account })),
    });
    setKey('');
    setFormOpen(true);
  };
  const onSave = async () => {
    const payload: GooseSpec = {
      ...spec,
      deployments: deployments.filter((d) => d.id.trim() !== ''),
    };
    if (payload.role === 'exit') {
      payload.deployments = [];
      payload.forwardListen = 0;
    }
    setSaving(true);
    try {
      const msg = editing
        ? await update({ id: editing.id, spec: payload, key: key || undefined })
        : await create({ spec: payload, key: key || undefined });
      if (msg?.success) {
        setFormOpen(false);
        messageApi.success(t(editing ? 'pages.goose.toasts.update' : 'pages.goose.toasts.add'));
        if (!editing && payload.role === 'exit') {
          const createdId = (msg.obj as GooseRecord | undefined)?.id;
          if (createdId) {
            const code = await fetchGooseAppsScript(createdId).catch(() => '');
            if (code) setAppsScript(code);
          }
        }
      }
    } finally {
      setSaving(false);
    }
  };
  const onService = async (profile: GooseRecord, action: string) => {
    setBusy(`${profile.id}-${action}`);
    try {
      const msg = await service({ id: profile.id, action });
      if (msg?.success) refetch();
    } finally {
      setBusy('');
    }
  };
  const onTest = async (profile: GooseRecord) => {
    setBusy(`${profile.id}-test`);
    try {
      const msg = await testGoose(profile.id);
      if (msg?.success) messageApi.success(String(msg.obj ?? t('pages.goose.toasts.test')));
    } finally {
      setBusy('');
    }
  };
  const onDelete = (profile: GooseRecord) => {
    modal.confirm({
      title: t('pages.goose.deleteConfirm', { name: profile.name }),
      okText: t('delete'),
      okType: 'danger',
      cancelText: t('cancel'),
      onOk: async () => {
        const msg = await remove(profile.id);
        if (msg?.success) messageApi.success(t('pages.goose.toasts.delete'));
      },
    });
  };
  const showText = async (fetcher: () => Promise<string>, setter: (v: string) => void) => {
    try {
      setter(await fetcher());
    } catch (err) {
      messageApi.error(err instanceof Error ? err.message : t('somethingWentWrong'));
    }
  };
  const onImport = async () => {
    try {
      const preview = await importGoosePreview(
        importCode.trim(),
        importName.trim() || 'goose-main',
      );
      setImportOpen(false);
      setImportCode('');
      setEditing(null);
      setSpec({ ...defaultSpec(), ...preview.spec, deployments: [{ id: '', account: 'acct-a' }] });
      setKey(preview.key);
      setFormOpen(true);
    } catch (err) {
      messageApi.error(err instanceof Error ? err.message : t('somethingWentWrong'));
    }
  };
  const openPcConfig = (profile: GooseRecord) => {
    setPcProfile(profile);
    setPcSocksPort(1080);
    setPcDeployments([{ id: '', account: 'acct-a' }]);
    setPcConfig('');
  };
  const generatePcConfig = async () => {
    if (!pcProfile) return;
    setPcBusy(true);
    try {
      const deployments =
        pcProfile.spec.role === 'exit'
          ? pcDeployments.filter((d) => d.id.trim() !== '')
          : [];
      const exported = await fetchGoosePCConfig(pcProfile.id, pcSocksPort, deployments);
      setPcConfig(exported.config);
    } catch (err) {
      messageApi.error(err instanceof Error ? err.message : t('somethingWentWrong'));
    } finally {
      setPcBusy(false);
    }
  };
  const downloadPcConfig = () => {
    const url = URL.createObjectURL(new Blob([pcConfig], { type: 'application/json' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = 'client_config.json';
    a.click();
    URL.revokeObjectURL(url);
  };
  const copy = async (text: string) => {
    await navigator.clipboard.writeText(text);
    messageApi.success(t('pages.goose.copied'));
  };
  const label = (text: string) => <Typography.Text strong>{text}</Typography.Text>;

  return (
    <Space direction="vertical" size="middle" style={{ width: '100%' }}>
      {messageContextHolder}
      {modalContextHolder}
      <Divider>{t('pages.goose.title')}</Divider>
      <Alert type="info" showIcon message={t('pages.goose.hint')} />
      <Alert type="warning" showIcon message={t('pages.goose.limits')} />
      {env && !env.clientInstalled && !env.serverInstalled && (
        <Alert type="warning" showIcon message={t('pages.goose.notInstalled')} />
      )}
      {env && (env.clientInstalled || env.serverInstalled) && (
        <Typography.Text type="secondary">
          {t('pages.goose.installedVersion', { version: env.version || env.pinned })}
        </Typography.Text>
      )}
      <Space wrap>
        <Button type="primary" icon={<PlusOutlined aria-hidden />} onClick={openCreate}>
          {t('pages.goose.create')}
        </Button>
        <Button icon={<ImportOutlined aria-hidden />} onClick={() => setImportOpen(true)}>
          {t('pages.goose.import')}
        </Button>
        <Button icon={<ReloadOutlined aria-hidden />} onClick={() => refetch()}>
          {t('refresh')}
        </Button>
      </Space>

      {profiles.length === 0 ? (
        <Card>
          <Empty description={t('pages.goose.empty')} />
        </Card>
      ) : (
        <Row gutter={[16, 16]}>
          {profiles.map((profile) => (
            <Col key={profile.id} xs={24} lg={12}>
              <Card
                title={
                  <Space wrap>
                    <Badge status={profile.status?.healthy ? 'success' : 'default'} />
                    {profile.name}
                    <Tag>
                      {profile.spec.role === 'exit'
                        ? t('pages.goose.roleExit')
                        : t('pages.goose.roleEntry')}
                    </Tag>
                    <Tag>{profile.status?.service ?? 'unknown'}</Tag>
                  </Space>
                }
                extra={
                  <Space>
                    <Button
                      size="small"
                      icon={<EditOutlined aria-hidden />}
                      onClick={() => openEdit(profile)}
                    />
                    <Button
                      size="small"
                      danger
                      icon={<DeleteOutlined aria-hidden />}
                      onClick={() => onDelete(profile)}
                    />
                  </Space>
                }
              >
                <Space direction="vertical" style={{ width: '100%' }}>
                  <Typography.Text type="secondary">
                    {profile.spec.role === 'exit'
                      ? t('pages.goose.exitSummary', {
                          address: profile.spec.publicAddress ?? '',
                          port: profile.spec.serverPort ?? 8446,
                        })
                      : t('pages.goose.entrySummary', {
                          socks: profile.spec.socksPort ?? 10808,
                          deployments: profile.spec.deployments?.length ?? 0,
                          forward: profile.spec.forwardListen
                            ? `${profile.spec.forwardListen} → ${profile.spec.forwardTarget ?? ''}`
                            : '—',
                        })}
                  </Typography.Text>
                  {profile.status?.detail && (
                    <Typography.Text type="secondary">{profile.status.detail}</Typography.Text>
                  )}
                  {profile.status?.forwardState && (
                    <Typography.Text type="secondary">
                      {t('pages.goose.forwardState', { state: profile.status.forwardState })}
                    </Typography.Text>
                  )}
                  {profile.status?.statsLine && (
                    <Typography.Text type="secondary" style={{ wordBreak: 'break-all' }}>
                      {profile.status.statsLine}
                    </Typography.Text>
                  )}
                  <Space wrap>
                    <Button
                      size="small"
                      icon={<PlayCircleOutlined aria-hidden />}
                      loading={busy === `${profile.id}-start`}
                      onClick={() => onService(profile, 'start')}
                    >
                      {t('pages.goose.start')}
                    </Button>
                    <Button
                      size="small"
                      icon={<PoweroffOutlined aria-hidden />}
                      loading={busy === `${profile.id}-stop`}
                      onClick={() => onService(profile, 'stop')}
                    >
                      {t('pages.goose.stop')}
                    </Button>
                    <Button
                      size="small"
                      icon={<ReloadOutlined aria-hidden />}
                      loading={busy === `${profile.id}-restart`}
                      onClick={() => onService(profile, 'restart')}
                    >
                      {t('pages.goose.restart')}
                    </Button>
                    <Button
                      size="small"
                      icon={<ThunderboltOutlined aria-hidden />}
                      loading={busy === `${profile.id}-test`}
                      onClick={() => onTest(profile)}
                    >
                      {t('pages.goose.test')}
                    </Button>
                    {profile.spec.role === 'exit' && (
                      <>
                        <Button
                          size="small"
                          icon={<CodeOutlined aria-hidden />}
                          onClick={() =>
                            showText(() => fetchGooseAppsScript(profile.id), setAppsScript)
                          }
                        >
                          {t('pages.goose.appsScript')}
                        </Button>
                        <Button
                          size="small"
                          icon={<ShareAltOutlined aria-hidden />}
                          onClick={() =>
                            showText(() => fetchGoosePairing(profile.id), setPairingCode)
                          }
                        >
                          {t('pages.goose.pairing')}
                        </Button>
                      </>
                    )}
                    <Button
                      size="small"
                      icon={<DownloadOutlined aria-hidden />}
                      onClick={() => openPcConfig(profile)}
                    >
                      {t('pages.goose.pcConfig')}
                    </Button>
                    <Button
                      size="small"
                      icon={<FileTextOutlined aria-hidden />}
                      onClick={() => showText(() => fetchGooseLogs(profile.id), setLogs)}
                    >
                      {t('pages.goose.logs')}
                    </Button>
                  </Space>
                </Space>
              </Card>
            </Col>
          ))}
        </Row>
      )}

      <Modal
        open={formOpen}
        title={t('pages.goose.formTitle')}
        okText={t('save')}
        cancelText={t('cancel')}
        confirmLoading={saving}
        onCancel={() => setFormOpen(false)}
        onOk={onSave}
        width={640}
      >
        <Space direction="vertical" size="middle" style={{ width: '100%' }}>
          <div>
            {label(t('pages.goose.name'))}
            <Input
              aria-label={t('pages.goose.name')}
              value={spec.name}
              onChange={(e) => patch({ name: e.target.value })}
            />
          </div>
          <div>
            {label(t('pages.goose.role'))}
            <br />
            <Radio.Group
              aria-label={t('pages.goose.role')}
              value={spec.role}
              onChange={(e) => patch({ role: e.target.value })}
            >
              <Radio.Button value="exit">{t('pages.goose.roleExit')}</Radio.Button>
              <Radio.Button value="entry">{t('pages.goose.roleEntry')}</Radio.Button>
            </Radio.Group>
          </div>
          {spec.role === 'exit' ? (
            <>
              <Alert type="info" showIcon message={t('pages.goose.exitHint')} />
              <div>
                {label(t('pages.goose.publicAddress'))}
                <Input
                  aria-label={t('pages.goose.publicAddress')}
                  value={spec.publicAddress}
                  placeholder="203.0.113.10"
                  onChange={(e) => patch({ publicAddress: e.target.value })}
                />
              </div>
              <div>
                {label(t('pages.goose.serverPort'))}
                <br />
                <InputNumber
                  aria-label={t('pages.goose.serverPort')}
                  value={spec.serverPort}
                  min={1}
                  max={65535}
                  onChange={(v) => patch({ serverPort: v ?? 8446 })}
                />
              </div>
              <div>
                {label(t('pages.goose.forwardTarget'))}
                <Input
                  aria-label={t('pages.goose.forwardTarget')}
                  value={spec.forwardTarget}
                  placeholder="127.0.0.1:2087"
                  onChange={(e) => patch({ forwardTarget: e.target.value })}
                />
                <Typography.Text type="secondary">
                  {t('pages.goose.forwardTargetHint')}
                </Typography.Text>
              </div>
              <div>
                {label(t('pages.goose.upstreamProxy'))}
                <Input
                  aria-label={t('pages.goose.upstreamProxy')}
                  value={spec.upstreamProxy}
                  placeholder="socks5://127.0.0.1:40000"
                  onChange={(e) => patch({ upstreamProxy: e.target.value })}
                />
              </div>
            </>
          ) : (
            <>
              <Alert type="info" showIcon message={t('pages.goose.entryHint')} />
              <div>
                {label(t('pages.goose.deployments'))}
                <Space direction="vertical" style={{ width: '100%' }}>
                  {deployments.map((d, i) => (
                    <Space key={i} style={{ width: '100%' }}>
                      <Input
                        aria-label={t('pages.goose.deploymentId')}
                        value={d.id}
                        placeholder={editing ? t('pages.goose.deploymentKeep') : 'AKfycb...'}
                        style={{ width: 340 }}
                        onChange={(e) => {
                          const next = [...deployments];
                          next[i] = { ...next[i], id: e.target.value };
                          patch({ deployments: next });
                        }}
                      />
                      <Input
                        aria-label={t('pages.goose.account')}
                        value={d.account}
                        placeholder="acct-a"
                        style={{ width: 120 }}
                        onChange={(e) => {
                          const next = [...deployments];
                          next[i] = { ...next[i], account: e.target.value };
                          patch({ deployments: next });
                        }}
                      />
                      <Button
                        danger
                        icon={<DeleteOutlined aria-hidden />}
                        onClick={() =>
                          patch({ deployments: deployments.filter((_, j) => j !== i) })
                        }
                      />
                    </Space>
                  ))}
                  <Button
                    icon={<PlusOutlined aria-hidden />}
                    onClick={() =>
                      patch({ deployments: [...deployments, { id: '', account: '' }] })
                    }
                  >
                    {t('pages.goose.addDeployment')}
                  </Button>
                  <Typography.Text type="secondary">
                    {t('pages.goose.deploymentsHint')}
                  </Typography.Text>
                </Space>
              </div>
              <Space wrap>
                <div>
                  {label(t('pages.goose.socksPort'))}
                  <br />
                  <InputNumber
                    aria-label={t('pages.goose.socksPort')}
                    value={spec.socksPort}
                    min={1}
                    max={65535}
                    onChange={(v) => patch({ socksPort: v ?? 10808 })}
                  />
                </div>
                <div>
                  {label(t('pages.goose.forwardListen'))}
                  <br />
                  <InputNumber
                    aria-label={t('pages.goose.forwardListen')}
                    value={spec.forwardListen}
                    min={0}
                    max={65535}
                    onChange={(v) => patch({ forwardListen: v ?? 0 })}
                  />
                </div>
                <div>
                  {label(t('pages.goose.coalesce'))}
                  <br />
                  <InputNumber
                    aria-label={t('pages.goose.coalesce')}
                    value={spec.coalesceMs}
                    min={0}
                    max={200}
                    onChange={(v) => patch({ coalesceMs: v ?? 0 })}
                  />
                </div>
                <div>
                  {label(t('pages.goose.idleSlots'))}
                  <br />
                  <InputNumber
                    aria-label={t('pages.goose.idleSlots')}
                    value={spec.idleSlots}
                    min={1}
                    max={3}
                    onChange={(v) => patch({ idleSlots: v ?? 2 })}
                  />
                </div>
              </Space>
              <div>
                {label(t('pages.goose.forwardTarget'))}
                <Input
                  aria-label={t('pages.goose.forwardTarget')}
                  value={spec.forwardTarget}
                  placeholder="127.0.0.1:2087"
                  onChange={(e) => patch({ forwardTarget: e.target.value })}
                />
              </div>
              <div>
                {label(t('pages.goose.snis'))}
                <Select
                  aria-label={t('pages.goose.snis')}
                  mode="multiple"
                  tagRender={selectTagRender}
                  value={spec.snis}
                  style={{ width: '100%' }}
                  options={SNI_OPTIONS.map((s) => ({ value: s, label: s }))}
                  onChange={(v) => patch({ snis: v })}
                />
              </div>
              <div>
                {label(t('pages.goose.googleHost'))}
                <Input
                  aria-label={t('pages.goose.googleHost')}
                  value={spec.googleHost}
                  onChange={(e) => patch({ googleHost: e.target.value })}
                />
              </div>
            </>
          )}
          <div>
            {label(t('pages.goose.key'))}
            <Input.Password
              aria-label={t('pages.goose.key')}
              value={key}
              placeholder={t('pages.goose.keyPlaceholder')}
              onChange={(e) => setKey(e.target.value)}
            />
            <Typography.Text type="secondary">{t('pages.goose.keyHint')}</Typography.Text>
          </div>
        </Space>
      </Modal>

      <Modal
        open={!!pairingCode}
        title={t('pages.goose.pairingTitle')}
        footer={[
          <Button
            key="copy"
            type="primary"
            icon={<CopyOutlined aria-hidden />}
            onClick={() => copy(pairingCode)}
          >
            {t('pages.goose.copy')}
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
          message={t('pages.goose.pairingWarning')}
          style={{ marginBottom: 12 }}
        />
        <Input.TextArea aria-label={t('pages.goose.name')} value={pairingCode} readOnly rows={4} />
      </Modal>

      <Modal
        open={!!appsScript}
        title={t('pages.goose.appsScriptTitle')}
        width={760}
        footer={[
          <Button
            key="copy"
            type="primary"
            icon={<CopyOutlined aria-hidden />}
            onClick={() => copy(appsScript)}
          >
            {t('pages.goose.copy')}
          </Button>,
          <Button key="close" onClick={() => setAppsScript('')}>
            {t('close')}
          </Button>,
        ]}
        onCancel={() => setAppsScript('')}
      >
        <Space direction="vertical" style={{ width: '100%' }}>
          <Typography.Text>{t('pages.goose.appsScriptSteps')}</Typography.Text>
          <Input.TextArea
            aria-label={t('pages.goose.appsScript')}
            value={appsScript}
            readOnly
            rows={14}
          />
        </Space>
      </Modal>

      <Modal
        open={importOpen}
        title={t('pages.goose.importTitle')}
        okText={t('pages.goose.import')}
        cancelText={t('cancel')}
        onCancel={() => setImportOpen(false)}
        onOk={onImport}
      >
        <Space direction="vertical" style={{ width: '100%' }}>
          <Input
            aria-label={t('pages.goose.name')}
            value={importName}
            placeholder={t('pages.goose.name')}
            onChange={(e) => setImportName(e.target.value)}
          />
          <Input.TextArea
            aria-label="goose1-..."
            value={importCode}
            rows={4}
            placeholder="goose1-..."
            onChange={(e) => setImportCode(e.target.value)}
          />
        </Space>
      </Modal>

      <Modal
        open={!!pcProfile}
        title={t('pages.goose.pcConfigTitle')}
        width={760}
        footer={[
          <Button key="generate" type="primary" loading={pcBusy} onClick={generatePcConfig}>
            {t('pages.goose.pcGenerate')}
          </Button>,
          <Button
            key="download"
            icon={<DownloadOutlined aria-hidden />}
            disabled={!pcConfig}
            onClick={downloadPcConfig}
          >
            {t('pages.goose.pcDownload')}
          </Button>,
          <Button
            key="copy"
            icon={<CopyOutlined aria-hidden />}
            disabled={!pcConfig}
            onClick={() => copy(pcConfig)}
          >
            {t('pages.goose.copy')}
          </Button>,
          <Button key="close" onClick={() => setPcProfile(null)}>
            {t('close')}
          </Button>,
        ]}
        onCancel={() => setPcProfile(null)}
      >
        <Space direction="vertical" size="middle" style={{ width: '100%' }}>
          <Alert type="warning" showIcon message={t('pages.goose.pcWarning')} />
          <Typography.Text>{t('pages.goose.pcSteps', { port: pcSocksPort })}</Typography.Text>
          <Typography.Link
            href="https://github.com/kianmhz/GooseRelayVPN/releases/download/v1.7.1/GooseRelayVPN-client-v1.7.1-windows-amd64.zip"
            target="_blank"
            rel="noreferrer"
          >
            {t('pages.goose.pcDownloadClient')}
          </Typography.Link>
          <div>
            {label(t('pages.goose.pcSocksPort'))}
            <br />
            <InputNumber
              aria-label={t('pages.goose.pcSocksPort')}
              value={pcSocksPort}
              min={1}
              max={65535}
              onChange={(v) => {
                setPcSocksPort(v ?? 1080);
                setPcConfig('');
              }}
            />
          </div>
          {pcProfile?.spec.role === 'exit' && (
            <div>
              {label(t('pages.goose.deployments'))}
              <Space direction="vertical" style={{ width: '100%' }}>
                {pcDeployments.map((d, i) => (
                  <Space key={i} style={{ width: '100%' }}>
                    <Input
                      aria-label={t('pages.goose.deploymentId')}
                      value={d.id}
                      placeholder="AKfycb..."
                      style={{ width: 340 }}
                      onChange={(e) => {
                        const next = [...pcDeployments];
                        next[i] = { ...next[i], id: e.target.value };
                        setPcDeployments(next);
                        setPcConfig('');
                      }}
                    />
                    <Input
                      aria-label={t('pages.goose.account')}
                      value={d.account}
                      placeholder="acct-a"
                      style={{ width: 120 }}
                      onChange={(e) => {
                        const next = [...pcDeployments];
                        next[i] = { ...next[i], account: e.target.value };
                        setPcDeployments(next);
                        setPcConfig('');
                      }}
                    />
                    <Button
                      danger
                      icon={<DeleteOutlined aria-hidden />}
                      onClick={() =>
                        setPcDeployments(pcDeployments.filter((_, j) => j !== i))
                      }
                    />
                  </Space>
                ))}
                <Button
                  icon={<PlusOutlined aria-hidden />}
                  onClick={() =>
                    setPcDeployments([...pcDeployments, { id: '', account: '' }])
                  }
                >
                  {t('pages.goose.addDeployment')}
                </Button>
                <Typography.Text type="secondary">
                  {t('pages.goose.pcExitDeploymentsHint')}
                </Typography.Text>
              </Space>
            </div>
          )}
          {pcProfile?.spec.role === 'entry' && (
            <Typography.Text type="secondary">{t('pages.goose.pcEntryHint')}</Typography.Text>
          )}
          {pcConfig && (
            <Input.TextArea
              aria-label={t('pages.goose.pcConfig')}
              value={pcConfig}
              readOnly
              rows={14}
            />
          )}
        </Space>
      </Modal>

      <Modal
        open={!!logs}
        title={t('pages.goose.logs')}
        width={860}
        footer={null}
        onCancel={() => setLogs('')}
      >
        <pre style={{ maxHeight: 480, overflow: 'auto', whiteSpace: 'pre-wrap' }}>{logs}</pre>
      </Modal>
    </Space>
  );
}
