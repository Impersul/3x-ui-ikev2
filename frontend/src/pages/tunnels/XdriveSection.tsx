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
  Popover,
  Radio,
  Row,
  Select,
  Space,
  Tag,
  Typography,
  message,
} from 'antd';
import {
  CopyOutlined,
  DeleteOutlined,
  DownloadOutlined,
  EditOutlined,
  FileTextOutlined,
  ImportOutlined,
  PlayCircleOutlined,
  PlusOutlined,
  PoweroffOutlined,
  QuestionCircleOutlined,
  ReloadOutlined,
  ShareAltOutlined,
  ThunderboltOutlined,
} from '@ant-design/icons';

import {
  fetchXdriveLogs,
  fetchXdrivePairing,
  fetchXdrivePcConfig,
  importXdrivePreview,
  testXdrive,
  testXdriveCredentials,
  useXdriveEnvQuery,
  useXdriveMutations,
  useXdriveQuery,
  type XdriveEnv,
  type XdrivePcConfig,
  type XdriveRecord,
  type XdriveSecret,
  type XdriveSpec,
  type XdriveTestCredentials,
} from '@/api/queries/useXdriveQuery';

function defaultSpec(env?: XdriveEnv): XdriveSpec {
  return {
    name: 'xdrive-main',
    role: 'exit',
    folderId: '',
    eagerWindowMs: 10000,
    alpn: 'h2',
    address: 'www.google.com',
    serverName: 'www.google.com',
    exitPort: env?.suggestedExitPort ?? 10000,
    forwardListen: env?.suggestedForwardPort ?? 2100,
    targetHost: '127.0.0.1',
    targetPort: 2095,
  };
}

function maskFolder(folderId?: string): string {
  if (!folderId) return '—';
  if (folderId.length <= 10) return `${folderId.slice(0, 2)}…`;
  return `${folderId.slice(0, 4)}…${folderId.slice(-4)}`;
}

// Help icon beside a field label: hover on desktop, tap/click on mobile
// (and keyboard-focusable button) opens a popover explaining the field.
function HelpIcon({ ariaLabel, help }: { ariaLabel: string; help: string }) {
  return (
    <Popover
      content={<div style={{ maxWidth: 320 }}>{help}</div>}
      trigger={['hover', 'click']}
      placement="top"
    >
      <Button
        type="text"
        size="small"
        aria-label={ariaLabel}
        icon={<QuestionCircleOutlined aria-hidden />}
        style={{ height: 'auto', padding: '0 2px', lineHeight: 1 }}
      />
    </Popover>
  );
}

export default function XdriveSection() {
  const { t } = useTranslation();
  const tk = (k: string, opts?: Record<string, string | number>) =>
    t('pages.xdrive.' + k, opts ?? {});
  const [modal, modalContextHolder] = Modal.useModal();
  const [messageApi, messageContextHolder] = message.useMessage();
  const { profiles, refetch } = useXdriveQuery();
  const { data: env } = useXdriveEnvQuery();
  const { create, update, remove, service } = useXdriveMutations();

  const [formOpen, setFormOpen] = useState(false);
  const [editing, setEditing] = useState<XdriveRecord | null>(null);
  const [spec, setSpec] = useState<XdriveSpec>(defaultSpec());
  const [secret, setSecret] = useState<XdriveSecret>({});
  const [xmuxText, setXmuxText] = useState('');
  const [saving, setSaving] = useState(false);
  const [credBusy, setCredBusy] = useState(false);
  const [credResult, setCredResult] = useState<XdriveTestCredentials | null>(null);
  const [busy, setBusy] = useState('');
  const [pairingCode, setPairingCode] = useState('');
  const [importOpen, setImportOpen] = useState(false);
  const [importCode, setImportCode] = useState('');
  const [importName, setImportName] = useState('xdrive-main');
  const [logs, setLogs] = useState('');
  const [exportProfile, setExportProfile] = useState<XdriveRecord | null>(null);
  const [exportKind, setExportKind] = useState<'pc' | 'android'>('pc');
  const [socksPort, setSocksPort] = useState(10808);
  const [exported, setExported] = useState<XdrivePcConfig | null>(null);
  const [exportBusy, setExportBusy] = useState(false);

  const patch = (p: Partial<XdriveSpec>) => setSpec((s) => ({ ...s, ...p }));
  const patchSecret = (p: Partial<XdriveSecret>) => setSecret((s) => ({ ...s, ...p }));

  const helpLabel = (labelKey: string, helpKey: string) => (
    <Space size={2} align="center">
      <Typography.Text strong>{tk(labelKey)}</Typography.Text>
      <HelpIcon ariaLabel={tk('help.aria', { field: tk(labelKey) })} help={tk(helpKey)} />
    </Space>
  );

  const openForm = (
    profile: XdriveRecord | null,
    initialSpec: XdriveSpec,
    initialSecret: XdriveSecret,
  ) => {
    setEditing(profile);
    setSpec(initialSpec);
    setSecret(initialSecret);
    setXmuxText(
      initialSpec.xmux && Object.keys(initialSpec.xmux).length > 0
        ? JSON.stringify(initialSpec.xmux, null, 2)
        : '',
    );
    setCredResult(null);
    setFormOpen(true);
  };
  const openCreate = () => openForm(null, defaultSpec(env), {});
  const openEdit = (profile: XdriveRecord) =>
    openForm(profile, { ...defaultSpec(env), ...profile.spec }, {});

  const onSave = async () => {
    const payload: XdriveSpec = { ...spec };
    const xmuxTrimmed = xmuxText.trim();
    if (xmuxTrimmed) {
      try {
        const parsed: unknown = JSON.parse(xmuxTrimmed);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          throw new Error('xmux must be a JSON object');
        }
        payload.xmux = parsed as Record<string, unknown>;
      } catch {
        messageApi.error(tk('xmuxInvalid'));
        return;
      }
    } else {
      delete payload.xmux;
    }
    setSaving(true);
    try {
      const msg = editing
        ? await update({ id: editing.id, spec: payload, secret })
        : await create({ spec: payload, secret });
      if (msg?.success) {
        setFormOpen(false);
        setSecret({});
        messageApi.success(tk(editing ? 'toasts.update' : 'toasts.add'));
      }
    } finally {
      setSaving(false);
    }
  };
  const onTestCredentials = async () => {
    setCredBusy(true);
    setCredResult(null);
    try {
      const result = await testXdriveCredentials({
        clientId: secret.clientId ?? '',
        clientSecret: secret.clientSecret ?? '',
        refreshToken: secret.refreshToken ?? '',
        folderId: spec.folderId ?? '',
        profileId: editing?.id,
      });
      setCredResult(result);
      if (result.ok) messageApi.success(tk('toasts.testCredentials'));
    } catch (err) {
      setCredResult({
        ok: false,
        detail: err instanceof Error ? err.message : t('somethingWentWrong'),
      });
    } finally {
      setCredBusy(false);
    }
  };
  const onService = async (profile: XdriveRecord, action: string) => {
    setBusy(`${profile.id}-${action}`);
    try {
      const msg = await service({ id: profile.id, action });
      if (msg?.success) {
        messageApi.success(tk('toasts.service'));
        refetch();
      }
    } finally {
      setBusy('');
    }
  };
  const onTest = async (profile: XdriveRecord) => {
    setBusy(`${profile.id}-test`);
    try {
      const msg = await testXdrive(profile.id);
      if (msg?.success) messageApi.success(String(msg.obj ?? msg.msg ?? tk('toasts.test')));
    } finally {
      setBusy('');
    }
  };
  const onDelete = (profile: XdriveRecord) => {
    modal.confirm({
      title: tk('deleteConfirm', { name: profile.name }),
      okText: t('delete'),
      okType: 'danger',
      cancelText: t('cancel'),
      onOk: async () => {
        const msg = await remove(profile.id);
        if (msg?.success) messageApi.success(tk('toasts.delete'));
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
      const preview = await importXdrivePreview(
        importCode.trim(),
        importName.trim() || 'xdrive-main',
      );
      setImportOpen(false);
      setImportCode('');
      openForm(null, { ...defaultSpec(env), ...preview.spec }, preview.secret);
      messageApi.success(tk('toasts.import'));
    } catch (err) {
      messageApi.error(err instanceof Error ? err.message : t('somethingWentWrong'));
    }
  };
  const openExport = (profile: XdriveRecord) => {
    setExportProfile(profile);
    setExportKind('pc');
    setSocksPort(10808);
    setExported(null);
  };
  const generateExport = async () => {
    if (!exportProfile) return;
    setExportBusy(true);
    try {
      setExported(await fetchXdrivePcConfig(exportProfile.id, exportKind, socksPort));
      messageApi.success(tk('toasts.pcConfig'));
    } catch (err) {
      messageApi.error(err instanceof Error ? err.message : t('somethingWentWrong'));
    } finally {
      setExportBusy(false);
    }
  };
  const downloadConfig = () => {
    if (!exported) return;
    const url = URL.createObjectURL(new Blob([exported.content], { type: 'application/json' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = exported.fileName;
    a.click();
    URL.revokeObjectURL(url);
  };
  const copy = async (text: string) => {
    await navigator.clipboard.writeText(text);
    messageApi.success(tk('copied'));
  };
  const secretField = (labelKey: string, helpKey: string, field: keyof XdriveSecret) => (
    <div>
      {helpLabel(labelKey, helpKey)}
      <Input.Password
        aria-label={tk(labelKey)}
        value={secret[field] ?? ''}
        placeholder={editing ? tk('secretPlaceholder') : undefined}
        autoComplete="off"
        onChange={(e) => patchSecret({ [field]: e.target.value })}
      />
    </div>
  );
  const wizardStep = (stepKey: string, link?: { href: string; labelKey: string }) => (
    <li>
      <Typography.Text>{tk(stepKey)}</Typography.Text>
      {link && (
        <>
          {' '}
          <Typography.Link href={link.href} target="_blank" rel="noreferrer">
            {tk(link.labelKey)}
          </Typography.Link>
        </>
      )}
    </li>
  );

  return (
    <Space direction="vertical" size="middle" style={{ width: '100%' }}>
      {messageContextHolder}
      {modalContextHolder}
      <Divider>{tk('title')}</Divider>
      <Alert type="info" showIcon message={tk('hint')} />
      <Alert type="warning" showIcon message={tk('limits')} />
      {env && !env.xrayOk && (
        <Alert
          type="error"
          showIcon
          message={tk('xrayWarning', {
            version: env.xrayVersion || '—',
            min: env.minXrayVersion || '26.11.8',
            detail: env.xrayDetail || '',
          })}
        />
      )}
      {env?.xrayOk && (
        <Typography.Text type="secondary">
          {tk('xrayVersion', {
            version: env.xrayVersion || '—',
            min: env.minXrayVersion || '26.11.8',
          })}
        </Typography.Text>
      )}
      <Space wrap>
        <Button type="primary" icon={<PlusOutlined aria-hidden />} onClick={openCreate}>
          {tk('create')}
        </Button>
        <Button icon={<ImportOutlined aria-hidden />} onClick={() => setImportOpen(true)}>
          {tk('import')}
        </Button>
        <Button icon={<ReloadOutlined aria-hidden />} onClick={() => refetch()}>
          {t('refresh')}
        </Button>
      </Space>

      {profiles.length === 0 ? (
        <Card>
          <Empty description={tk('empty')} />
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
                    <Tag>{profile.spec.role === 'exit' ? tk('roleExit') : tk('roleEntry')}</Tag>
                    <Tag>{profile.status?.service ?? 'unknown'}</Tag>
                    <Tag color={profile.enabled ? 'success' : 'default'}>
                      {profile.enabled ? tk('enabled') : tk('disabled')}
                    </Tag>
                    <Tag>{profile.hasSecrets ? tk('hasSecrets') : tk('noSecrets')}</Tag>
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
                      ? tk('summaryExit', {
                          folder: maskFolder(profile.spec.folderId),
                          alpn: profile.spec.alpn ?? 'h2',
                          port: profile.spec.exitPort ?? 10000,
                        })
                      : tk('summaryEntry', {
                          folder: maskFolder(profile.spec.folderId),
                          alpn: profile.spec.alpn ?? 'h2',
                          forward:
                            profile.spec.forwardListen && profile.spec.forwardListen > 0
                              ? profile.spec.forwardListen
                              : '—',
                          target: `${profile.spec.targetHost ?? '127.0.0.1'}:${profile.spec.targetPort ?? 2095}`,
                        })}
                  </Typography.Text>
                  {profile.status?.detail && (
                    <Typography.Text type="secondary">{profile.status.detail}</Typography.Text>
                  )}
                  <Space wrap>
                    <Button
                      size="small"
                      icon={<PlayCircleOutlined aria-hidden />}
                      loading={busy === `${profile.id}-start`}
                      onClick={() => onService(profile, 'start')}
                    >
                      {tk('start')}
                    </Button>
                    <Button
                      size="small"
                      icon={<PoweroffOutlined aria-hidden />}
                      loading={busy === `${profile.id}-stop`}
                      onClick={() => onService(profile, 'stop')}
                    >
                      {tk('stop')}
                    </Button>
                    <Button
                      size="small"
                      icon={<ReloadOutlined aria-hidden />}
                      loading={busy === `${profile.id}-restart`}
                      onClick={() => onService(profile, 'restart')}
                    >
                      {tk('restart')}
                    </Button>
                    <Button
                      size="small"
                      icon={<ThunderboltOutlined aria-hidden />}
                      loading={busy === `${profile.id}-test`}
                      onClick={() => onTest(profile)}
                    >
                      {tk('test')}
                    </Button>
                    {profile.spec.role === 'exit' && (
                      <Button
                        size="small"
                        icon={<ShareAltOutlined aria-hidden />}
                        onClick={() =>
                          showText(() => fetchXdrivePairing(profile.id), setPairingCode)
                        }
                      >
                        {tk('pairing')}
                      </Button>
                    )}
                    <Button
                      size="small"
                      icon={<DownloadOutlined aria-hidden />}
                      onClick={() => openExport(profile)}
                    >
                      {tk('export')}
                    </Button>
                    <Button
                      size="small"
                      icon={<FileTextOutlined aria-hidden />}
                      onClick={() => showText(() => fetchXdriveLogs(profile.id), setLogs)}
                    >
                      {tk('logs')}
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
        title={tk('formTitle')}
        okText={t('save')}
        cancelText={t('cancel')}
        confirmLoading={saving}
        onCancel={() => {
          setFormOpen(false);
          setSecret({});
        }}
        onOk={onSave}
        width={720}
      >
        <Space direction="vertical" size="middle" style={{ width: '100%' }}>
          {editing && <Alert type="info" showIcon message={tk('immutableHint')} />}
          <div>
            {helpLabel('name', 'help.name')}
            <Input
              aria-label={tk('name')}
              value={spec.name}
              disabled={!!editing}
              onChange={(e) => patch({ name: e.target.value })}
            />
          </div>
          <div>
            {helpLabel('role', 'help.role')}
            <br />
            <Radio.Group
              aria-label={tk('role')}
              value={spec.role}
              disabled={!!editing}
              onChange={(e) => patch({ role: e.target.value })}
            >
              <Radio.Button value="exit">{tk('roleExit')}</Radio.Button>
              <Radio.Button value="entry">{tk('roleEntry')}</Radio.Button>
            </Radio.Group>
          </div>
          <Alert
            type="info"
            showIcon
            message={tk(spec.role === 'exit' ? 'exitHint' : 'entryHint')}
          />
          {!editing && spec.role === 'exit' && (
            <div>
              <Divider>{tk('wizard.title')}</Divider>
              <Alert type="warning" showIcon message={tk('wizard.warning')} />
              <ol style={{ paddingInlineStart: 20, marginBottom: 0 }}>
                {wizardStep('wizard.step1', {
                  href: 'https://console.cloud.google.com/',
                  labelKey: 'wizard.linkConsole',
                })}
                {wizardStep('wizard.step2', {
                  href: 'https://console.cloud.google.com/apis/library/drive.googleapis.com',
                  labelKey: 'wizard.linkDriveApi',
                })}
                {wizardStep('wizard.step3', {
                  href: 'https://console.cloud.google.com/auth/overview',
                  labelKey: 'wizard.linkConsent',
                })}
                {wizardStep('wizard.step4', {
                  href: 'https://console.cloud.google.com/auth/scopes',
                  labelKey: 'wizard.linkDataAccess',
                })}
                {wizardStep('wizard.step5', {
                  href: 'https://console.cloud.google.com/auth/clients',
                  labelKey: 'wizard.linkClients',
                })}
                {wizardStep('wizard.step6', {
                  href: 'https://developers.google.com/oauthplayground',
                  labelKey: 'wizard.linkPlayground',
                })}
                {wizardStep('wizard.step7')}
                {wizardStep('wizard.step8')}
              </ol>
            </div>
          )}
          <div>
            {helpLabel('folderId', 'help.folderId')}
            <Input
              aria-label={tk('folderId')}
              value={spec.folderId}
              placeholder="1AbCdEfGhIjKlMnOpQrStUvWxYz"
              onChange={(e) => patch({ folderId: e.target.value })}
            />
          </div>
          {secretField('clientId', 'help.clientId', 'clientId')}
          {secretField('clientSecret', 'help.clientSecret', 'clientSecret')}
          {secretField('refreshToken', 'help.refreshToken', 'refreshToken')}
          <Typography.Text type="secondary">{tk('secretHint')}</Typography.Text>
          <Space wrap>
            <Button
              icon={<ThunderboltOutlined aria-hidden />}
              loading={credBusy}
              onClick={onTestCredentials}
            >
              {tk('testCredentials')}
            </Button>
          </Space>
          {credResult && (
            <Alert
              type={credResult.ok ? 'success' : 'error'}
              showIcon
              message={
                credResult.ok
                  ? tk('testCredentialsOk', { folder: credResult.folderName || '—' })
                  : tk('testCredentialsFail')
              }
              description={credResult.detail || undefined}
            />
          )}
          <Space wrap>
            <div>
              {helpLabel('eagerWindowMs', 'help.eagerWindowMs')}
              <br />
              <InputNumber
                aria-label={tk('eagerWindowMs')}
                value={spec.eagerWindowMs}
                min={0}
                max={600000}
                onChange={(v) => patch({ eagerWindowMs: v ?? 10000 })}
              />
            </div>
            <div>
              {helpLabel('alpn', 'help.alpn')}
              <br />
              <Select
                aria-label={tk('alpn')}
                value={spec.alpn}
                style={{ width: 180 }}
                options={[
                  { value: 'h2', label: tk('alpnH2') },
                  { value: 'h3', label: tk('alpnH3') },
                ]}
                onChange={(v) => patch({ alpn: v })}
              />
            </div>
          </Space>
          <div>
            {helpLabel('address', 'help.address')}
            <Input
              aria-label={tk('address')}
              value={spec.address}
              placeholder="www.google.com"
              onChange={(e) => patch({ address: e.target.value })}
            />
          </div>
          <div>
            {helpLabel('serverName', 'help.serverName')}
            <Input
              aria-label={tk('serverName')}
              value={spec.serverName}
              placeholder="www.google.com"
              onChange={(e) => patch({ serverName: e.target.value })}
            />
          </div>
          <Space wrap>
            <div>
              {helpLabel('exitPort', 'help.exitPort')}
              <br />
              <InputNumber
                aria-label={tk('exitPort')}
                value={spec.exitPort}
                min={1}
                max={65535}
                onChange={(v) => patch({ exitPort: v ?? 10000 })}
              />
            </div>
            <div>
              {helpLabel('forwardListen', 'help.forwardListen')}
              <br />
              <InputNumber
                aria-label={tk('forwardListen')}
                value={spec.forwardListen}
                min={0}
                max={65535}
                onChange={(v) => patch({ forwardListen: v ?? 2100 })}
              />
            </div>
            <div>
              {helpLabel('targetHost', 'help.targetHost')}
              <br />
              <Input
                aria-label={tk('targetHost')}
                value={spec.targetHost}
                placeholder="127.0.0.1"
                style={{ width: 180 }}
                onChange={(e) => patch({ targetHost: e.target.value })}
              />
            </div>
            <div>
              {helpLabel('targetPort', 'help.targetPort')}
              <br />
              <InputNumber
                aria-label={tk('targetPort')}
                value={spec.targetPort}
                min={1}
                max={65535}
                onChange={(v) => patch({ targetPort: v ?? 2095 })}
              />
            </div>
          </Space>
          <Divider>{tk('advanced')}</Divider>
          <div>
            {helpLabel('xmux', 'help.xmux')}
            <Input.TextArea
              aria-label={tk('xmux')}
              value={xmuxText}
              rows={4}
              placeholder='{"maxConnections": 4}'
              onChange={(e) => setXmuxText(e.target.value)}
            />
            <Alert type="warning" showIcon message={tk('xmuxWarning')} />
          </div>
        </Space>
      </Modal>

      <Modal
        open={!!pairingCode}
        title={tk('pairingTitle')}
        footer={[
          <Button
            key="copy"
            type="primary"
            icon={<CopyOutlined aria-hidden />}
            onClick={() => copy(pairingCode)}
          >
            {tk('copy')}
          </Button>,
          <Button key="close" onClick={() => setPairingCode('')}>
            {t('close')}
          </Button>,
        ]}
        onCancel={() => setPairingCode('')}
      >
        <Space direction="vertical" style={{ width: '100%' }}>
          <Alert type="warning" showIcon message={tk('pairingWarning')} />
          <Input.TextArea aria-label={tk('pairing')} value={pairingCode} readOnly rows={4} />
        </Space>
      </Modal>

      <Modal
        open={importOpen}
        title={tk('importTitle')}
        okText={tk('import')}
        cancelText={t('cancel')}
        onCancel={() => setImportOpen(false)}
        onOk={onImport}
      >
        <Space direction="vertical" style={{ width: '100%' }}>
          <Typography.Text type="secondary">{tk('importHint')}</Typography.Text>
          <Input
            aria-label={tk('name')}
            value={importName}
            placeholder={tk('name')}
            onChange={(e) => setImportName(e.target.value)}
          />
          <Input.TextArea
            aria-label="xuixdrv1-..."
            value={importCode}
            rows={4}
            placeholder="xuixdrv1-..."
            onChange={(e) => setImportCode(e.target.value)}
          />
        </Space>
      </Modal>

      <Modal
        open={!!exportProfile}
        title={tk('exportTitle')}
        width={760}
        footer={[
          <Button key="generate" type="primary" loading={exportBusy} onClick={generateExport}>
            {tk('generate')}
          </Button>,
          <Button
            key="download"
            icon={<DownloadOutlined aria-hidden />}
            disabled={!exported}
            onClick={downloadConfig}
          >
            {tk('downloadConfig')}
          </Button>,
          <Button
            key="copy"
            icon={<CopyOutlined aria-hidden />}
            disabled={!exported}
            onClick={() => exported && copy(exported.content)}
          >
            {tk('copyConfig')}
          </Button>,
          <Button key="close" onClick={() => setExportProfile(null)}>
            {t('close')}
          </Button>,
        ]}
        onCancel={() => setExportProfile(null)}
      >
        <Space direction="vertical" size="middle" style={{ width: '100%' }}>
          <Alert type="warning" showIcon message={tk('exportWarning')} />
          <div>
            {helpLabel('exportKind', 'help.exportKind')}
            <br />
            <Radio.Group
              aria-label={tk('exportKind')}
              value={exportKind}
              onChange={(e) => {
                setExportKind(e.target.value);
                setExported(null);
              }}
            >
              <Radio.Button value="pc">{tk('exportKindPc')}</Radio.Button>
              <Radio.Button value="android">{tk('exportKindAndroid')}</Radio.Button>
            </Radio.Group>
          </div>
          {exportKind === 'android' && (
            <Alert type="warning" showIcon message={tk('exportAndroidWarning')} />
          )}
          <div>
            {helpLabel('socksPort', 'help.socksPort')}
            <br />
            <InputNumber
              aria-label={tk('socksPort')}
              value={socksPort}
              min={1}
              max={65535}
              onChange={(v) => {
                setSocksPort(v ?? 10808);
                setExported(null);
              }}
            />
          </div>
          {exported && (
            <>
              <div>
                {helpLabel('instructions', 'help.instructions')}
                <Typography.Paragraph style={{ whiteSpace: 'pre-wrap' }}>
                  {exported.instructions}
                </Typography.Paragraph>
              </div>
              <Input.TextArea
                aria-label={tk('export')}
                value={exported.content}
                readOnly
                rows={14}
              />
            </>
          )}
        </Space>
      </Modal>

      <Modal
        open={!!logs}
        title={tk('logs')}
        width={860}
        footer={null}
        onCancel={() => setLogs('')}
      >
        <pre style={{ maxHeight: 480, overflow: 'auto', whiteSpace: 'pre-wrap' }}>{logs}</pre>
      </Modal>
    </Space>
  );
}
