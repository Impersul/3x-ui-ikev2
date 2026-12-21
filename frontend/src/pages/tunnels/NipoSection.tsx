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
  QRCode,
  Radio,
  Row,
  Select,
  Space,
  Switch,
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
  ReloadOutlined,
  ShareAltOutlined,
  ThunderboltOutlined,
} from '@ant-design/icons';

import { selectTagRender } from '@/components/form/SelectTag';
import {
  fetchNipoExport,
  fetchNipoLogs,
  fetchNipoPairing,
  importNipoPreview,
  testNipo,
  useNipoEnvQuery,
  useNipoMutations,
  useNipoQuery,
  type NipoExport,
  type NipoRecord,
  type NipoSecret,
  type NipoSpec,
} from '@/api/queries/useNipoQuery';

const METHOD_OPTIONS = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS'];

function defaultSpec(): NipoSpec {
  return {
    name: 'nipo-main',
    role: 'exit',
    peerHost: '',
    serverPort: 8448,
    socksPort: 10809,
    forwardListen: 2099,
    forwardTarget: '127.0.0.1:2095',
    protocol: 'mixed',
    traffic: 'both',
    aesEnable: true,
    tlsEnable: true,
    tunnelEnable: false,
    connectionReuse: true,
    fakeUrls: ['google.com', 'cloudflare.com', 'www.microsoft.com', 'www.apple.com'],
    methods: ['GET', 'POST', 'PUT', 'DELETE'],
    endPoints: ['api', 'login', 'user', 'update'],
    userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0',
    httpVersion: '1.1',
    pullTimeout: 1,
    timeout: 10,
    threads: 2,
    users: [{ name: 'user1', limit: '', enabled: true }],
    usageResetDay: 1,
    tlsCertFile: '',
    tlsKeyFile: '',
  };
}

export default function NipoSection() {
  const { t } = useTranslation();
  const [modal, modalContextHolder] = Modal.useModal();
  const [messageApi, messageContextHolder] = message.useMessage();
  const { profiles, refetch } = useNipoQuery();
  const { data: env } = useNipoEnvQuery();
  const { create, update, remove, service } = useNipoMutations();

  const [formOpen, setFormOpen] = useState(false);
  const [editing, setEditing] = useState<NipoRecord | null>(null);
  const [spec, setSpec] = useState<NipoSpec>(defaultSpec());
  const [secret, setSecret] = useState<NipoSecret>({});
  const [saving, setSaving] = useState(false);
  const [busy, setBusy] = useState('');
  const [pairingProfile, setPairingProfile] = useState<NipoRecord | null>(null);
  const [pairingUser, setPairingUser] = useState('');
  const [pairingCode, setPairingCode] = useState('');
  const [importOpen, setImportOpen] = useState(false);
  const [importCode, setImportCode] = useState('');
  const [importName, setImportName] = useState('nipo-main');
  const [logs, setLogs] = useState('');
  const [exportProfile, setExportProfile] = useState<NipoRecord | null>(null);
  const [exportUser, setExportUser] = useState('');
  const [agentPort, setAgentPort] = useState(8080);
  const [exported, setExported] = useState<NipoExport | null>(null);
  const [exportBusy, setExportBusy] = useState(false);

  const patch = (p: Partial<NipoSpec>) => setSpec((s) => ({ ...s, ...p }));
  const users = spec.users ?? [];

  const openCreate = () => {
    setEditing(null);
    setSpec(defaultSpec());
    setSecret({});
    setFormOpen(true);
  };
  const openEdit = (profile: NipoRecord) => {
    setEditing(profile);
    setSpec({ ...defaultSpec(), ...profile.spec });
    setSecret({});
    setFormOpen(true);
  };
  const onSave = async () => {
    const payload: NipoSpec = { ...spec };
    if (payload.role === 'exit') {
      payload.users = users.filter((u) => u.name.trim() !== '');
    } else {
      payload.users = [];
    }
    setSaving(true);
    try {
      const msg = editing
        ? await update({ id: editing.id, spec: payload, secret })
        : await create({ spec: payload, secret });
      if (msg?.success) {
        setFormOpen(false);
        messageApi.success(t(editing ? 'pages.nipo.toasts.update' : 'pages.nipo.toasts.add'));
      }
    } finally {
      setSaving(false);
    }
  };
  const onService = async (profile: NipoRecord, action: string) => {
    setBusy(`${profile.id}-${action}`);
    try {
      const msg = await service({ id: profile.id, action });
      if (msg?.success) refetch();
    } finally {
      setBusy('');
    }
  };
  const onTest = async (profile: NipoRecord) => {
    setBusy(`${profile.id}-test`);
    try {
      const msg = await testNipo(profile.id);
      if (msg?.success) messageApi.success(String(msg.obj ?? t('pages.nipo.toasts.test')));
    } finally {
      setBusy('');
    }
  };
  const onDelete = (profile: NipoRecord) => {
    modal.confirm({
      title: t('pages.nipo.deleteConfirm', { name: profile.name }),
      okText: t('delete'),
      okType: 'danger',
      cancelText: t('cancel'),
      onOk: async () => {
        const msg = await remove(profile.id);
        if (msg?.success) messageApi.success(t('pages.nipo.toasts.delete'));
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
  const openPairing = async (profile: NipoRecord) => {
    const first = (profile.spec.users ?? []).find((u) => u.enabled !== false);
    setPairingProfile(profile);
    setPairingUser(first?.name ?? '');
    setPairingCode('');
    await showText(() => fetchNipoPairing(profile.id, first?.name), setPairingCode);
  };
  const onPairingUser = async (user: string) => {
    setPairingUser(user);
    if (pairingProfile) {
      await showText(() => fetchNipoPairing(pairingProfile.id, user), setPairingCode);
    }
  };
  const onImport = async () => {
    try {
      const preview = await importNipoPreview(importCode.trim(), importName.trim() || 'nipo-main');
      setImportOpen(false);
      setImportCode('');
      setEditing(null);
      setSpec({ ...defaultSpec(), ...preview.spec });
      setSecret(preview.secret);
      setFormOpen(true);
    } catch (err) {
      messageApi.error(err instanceof Error ? err.message : t('somethingWentWrong'));
    }
  };
  const openExport = (profile: NipoRecord) => {
    const first = (profile.spec.users ?? []).find((u) => u.enabled !== false);
    setExportProfile(profile);
    setExportUser(first?.name ?? '');
    setAgentPort(8080);
    setExported(null);
  };
  const generateExport = async () => {
    if (!exportProfile) return;
    setExportBusy(true);
    try {
      setExported(await fetchNipoExport(exportProfile.id, exportUser, agentPort));
    } catch (err) {
      messageApi.error(err instanceof Error ? err.message : t('somethingWentWrong'));
    } finally {
      setExportBusy(false);
    }
  };
  const downloadConfig = () => {
    if (!exported) return;
    const url = URL.createObjectURL(new Blob([exported.config], { type: 'text/yaml' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = exported.filename;
    a.click();
    URL.revokeObjectURL(url);
  };
  const copy = async (text: string) => {
    await navigator.clipboard.writeText(text);
    messageApi.success(t('pages.nipo.copied'));
  };
  const label = (text: string) => <Typography.Text strong>{text}</Typography.Text>;
  const switchRow = (
    text: string,
    checked: boolean,
    onChange: (v: boolean) => void,
    hint?: string,
  ) => (
    <Space>
      <Switch aria-label={text} checked={checked} onChange={onChange} />
      <Typography.Text>{text}</Typography.Text>
      {hint && <Typography.Text type="secondary">{hint}</Typography.Text>}
    </Space>
  );

  return (
    <Space direction="vertical" size="middle" style={{ width: '100%' }}>
      {messageContextHolder}
      {modalContextHolder}
      <Divider>{t('pages.nipo.title')}</Divider>
      <Alert type="info" showIcon message={t('pages.nipo.hint')} />
      <Alert type="warning" showIcon message={t('pages.nipo.limits')} />
      {env && !env.installed && (
        <Alert type="warning" showIcon message={t('pages.nipo.notInstalled')} />
      )}
      {env?.installed && (
        <Typography.Text type="secondary">
          {t('pages.nipo.installedVersion', { version: env.pinned })}
        </Typography.Text>
      )}
      <Space wrap>
        <Button type="primary" icon={<PlusOutlined aria-hidden />} onClick={openCreate}>
          {t('pages.nipo.create')}
        </Button>
        <Button icon={<ImportOutlined aria-hidden />} onClick={() => setImportOpen(true)}>
          {t('pages.nipo.import')}
        </Button>
        <Button icon={<ReloadOutlined aria-hidden />} onClick={() => refetch()}>
          {t('refresh')}
        </Button>
      </Space>

      {profiles.length === 0 ? (
        <Card>
          <Empty description={t('pages.nipo.empty')} />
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
                        ? t('pages.nipo.roleExit')
                        : t('pages.nipo.roleEntry')}
                    </Tag>
                    <Tag>{profile.status?.service ?? 'unknown'}</Tag>
                    <Tag>
                      {profile.spec.tunnelEnable
                        ? t('pages.nipo.modeDirect')
                        : t('pages.nipo.modePolling')}
                    </Tag>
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
                      ? t('pages.nipo.exitSummary', {
                          address: profile.spec.peerHost ?? '',
                          port: profile.spec.serverPort ?? 8448,
                          users: profile.spec.users?.length ?? 0,
                        })
                      : t('pages.nipo.entrySummary', {
                          address: profile.spec.peerHost ?? '',
                          port: profile.spec.serverPort ?? 8448,
                          socks: profile.spec.socksPort ?? 10809,
                          forward:
                            profile.spec.forwardListen && profile.spec.forwardListen > 0
                              ? `${profile.spec.forwardListen} → ${profile.spec.forwardTarget ?? ''}`
                              : '—',
                        })}
                  </Typography.Text>
                  {profile.status?.detail && (
                    <Typography.Text type="secondary">{profile.status.detail}</Typography.Text>
                  )}
                  {profile.status?.forwardState && (
                    <Typography.Text type="secondary">
                      {t('pages.nipo.forwardState', { state: profile.status.forwardState })}
                    </Typography.Text>
                  )}
                  {profile.status?.ramMb ? (
                    <Typography.Text type="secondary">
                      RAM {profile.status.ramMb.toFixed(0)} MB
                    </Typography.Text>
                  ) : null}
                  <Space wrap>
                    <Button
                      size="small"
                      icon={<PlayCircleOutlined aria-hidden />}
                      loading={busy === `${profile.id}-start`}
                      onClick={() => onService(profile, 'start')}
                    >
                      {t('pages.nipo.start')}
                    </Button>
                    <Button
                      size="small"
                      icon={<PoweroffOutlined aria-hidden />}
                      loading={busy === `${profile.id}-stop`}
                      onClick={() => onService(profile, 'stop')}
                    >
                      {t('pages.nipo.stop')}
                    </Button>
                    <Button
                      size="small"
                      icon={<ReloadOutlined aria-hidden />}
                      loading={busy === `${profile.id}-restart`}
                      onClick={() => onService(profile, 'restart')}
                    >
                      {t('pages.nipo.restart')}
                    </Button>
                    <Button
                      size="small"
                      icon={<ThunderboltOutlined aria-hidden />}
                      loading={busy === `${profile.id}-test`}
                      onClick={() => onTest(profile)}
                    >
                      {t('pages.nipo.test')}
                    </Button>
                    {profile.spec.role === 'exit' && (
                      <Button
                        size="small"
                        icon={<ShareAltOutlined aria-hidden />}
                        onClick={() => openPairing(profile)}
                      >
                        {t('pages.nipo.pairing')}
                      </Button>
                    )}
                    <Button
                      size="small"
                      icon={<DownloadOutlined aria-hidden />}
                      onClick={() => openExport(profile)}
                    >
                      {t('pages.nipo.export')}
                    </Button>
                    <Button
                      size="small"
                      icon={<FileTextOutlined aria-hidden />}
                      onClick={() => showText(() => fetchNipoLogs(profile.id), setLogs)}
                    >
                      {t('pages.nipo.logs')}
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
        title={t('pages.nipo.formTitle')}
        okText={t('save')}
        cancelText={t('cancel')}
        confirmLoading={saving}
        onCancel={() => setFormOpen(false)}
        onOk={onSave}
        width={680}
      >
        <Space direction="vertical" size="middle" style={{ width: '100%' }}>
          <div>
            {label(t('pages.nipo.name'))}
            <Input
              aria-label={t('pages.nipo.name')}
              value={spec.name}
              onChange={(e) => patch({ name: e.target.value })}
            />
          </div>
          <div>
            {label(t('pages.nipo.role'))}
            <br />
            <Radio.Group
              aria-label={t('pages.nipo.role')}
              value={spec.role}
              onChange={(e) => patch({ role: e.target.value })}
            >
              <Radio.Button value="exit">{t('pages.nipo.roleExit')}</Radio.Button>
              <Radio.Button value="entry">{t('pages.nipo.roleEntry')}</Radio.Button>
            </Radio.Group>
          </div>
          <Alert
            type="info"
            showIcon
            message={t(spec.role === 'exit' ? 'pages.nipo.exitHint' : 'pages.nipo.entryHint')}
          />
          <div>
            {label(
              t(spec.role === 'exit' ? 'pages.nipo.peerHostExit' : 'pages.nipo.peerHostEntry'),
            )}
            <Input
              aria-label={t('pages.nipo.peerHostEntry')}
              value={spec.peerHost}
              placeholder="203.0.113.10"
              onChange={(e) => patch({ peerHost: e.target.value })}
            />
          </div>
          <Space wrap>
            <div>
              {label(t('pages.nipo.serverPort'))}
              <br />
              <InputNumber
                aria-label={t('pages.nipo.serverPort')}
                value={spec.serverPort}
                min={1}
                max={65535}
                onChange={(v) => patch({ serverPort: v ?? 8448 })}
              />
            </div>
            {spec.role === 'entry' && (
              <>
                <div>
                  {label(t('pages.nipo.socksPort'))}
                  <br />
                  <InputNumber
                    aria-label={t('pages.nipo.socksPort')}
                    value={spec.socksPort}
                    min={1}
                    max={65535}
                    onChange={(v) => patch({ socksPort: v ?? 10809 })}
                  />
                </div>
                <div>
                  {label(t('pages.nipo.forwardListen'))}
                  <br />
                  <InputNumber
                    aria-label={t('pages.nipo.forwardListen')}
                    value={spec.forwardListen}
                    min={-1}
                    max={65535}
                    onChange={(v) => patch({ forwardListen: v ?? 2099 })}
                  />
                </div>
              </>
            )}
          </Space>
          {spec.role === 'entry' && (
            <div>
              {label(t('pages.nipo.forwardTarget'))}
              <Input
                aria-label={t('pages.nipo.forwardTarget')}
                value={spec.forwardTarget}
                placeholder="127.0.0.1:2095"
                onChange={(e) => patch({ forwardTarget: e.target.value })}
              />
            </div>
          )}
          <Space wrap>
            <div>
              {label(t('pages.nipo.protocol'))}
              <br />
              <Select
                aria-label={t('pages.nipo.protocol')}
                value={spec.protocol}
                style={{ width: 180 }}
                options={[
                  { value: 'mixed', label: t('pages.nipo.protocolMixed') },
                  { value: 'socks5', label: t('pages.nipo.protocolSocks') },
                  { value: 'http', label: t('pages.nipo.protocolHttp') },
                ]}
                onChange={(v) => patch({ protocol: v })}
              />
            </div>
            <div>
              {label(t('pages.nipo.traffic'))}
              <br />
              <Select
                aria-label={t('pages.nipo.traffic')}
                value={spec.traffic}
                style={{ width: 180 }}
                options={[
                  { value: 'both', label: t('pages.nipo.trafficBoth') },
                  { value: 'tcp', label: t('pages.nipo.trafficTcp') },
                  { value: 'udp', label: t('pages.nipo.trafficUdp') },
                ]}
                onChange={(v) => patch({ traffic: v })}
              />
            </div>
          </Space>
          {switchRow(t('pages.nipo.aes'), spec.aesEnable !== false, (v) => patch({ aesEnable: v }))}
          {switchRow(t('pages.nipo.tls'), spec.tlsEnable !== false, (v) => patch({ tlsEnable: v }))}
          {switchRow(
            t('pages.nipo.tunnel'),
            !!spec.tunnelEnable,
            (v) => patch({ tunnelEnable: v, connectionReuse: v ? false : spec.connectionReuse }),
            t('pages.nipo.tunnelHint'),
          )}
          {switchRow(
            t('pages.nipo.reuse'),
            spec.connectionReuse !== false && !spec.tunnelEnable,
            (v) => patch({ connectionReuse: v }),
          )}
          <div>
            {label(t('pages.nipo.fakeUrls'))}
            <Select
              aria-label={t('pages.nipo.fakeUrls')}
              mode="tags"
              tagRender={selectTagRender}
              value={spec.fakeUrls}
              style={{ width: '100%' }}
              onChange={(v) => patch({ fakeUrls: v })}
            />
            <Typography.Text type="secondary">{t('pages.nipo.fakeUrlsHint')}</Typography.Text>
          </div>
          <Space wrap>
            <div>
              {label(t('pages.nipo.methods'))}
              <br />
              <Select
                aria-label={t('pages.nipo.methods')}
                mode="multiple"
                tagRender={selectTagRender}
                value={spec.methods}
                style={{ width: 300 }}
                options={METHOD_OPTIONS.map((m) => ({ value: m, label: m }))}
                onChange={(v) => patch({ methods: v })}
              />
            </div>
            <div>
              {label(t('pages.nipo.endPoints'))}
              <br />
              <Select
                aria-label={t('pages.nipo.endPoints')}
                mode="tags"
                tagRender={selectTagRender}
                value={spec.endPoints}
                style={{ width: 300 }}
                onChange={(v) => patch({ endPoints: v })}
              />
            </div>
          </Space>
          {spec.role === 'exit' ? (
            <div>
              {label(t('pages.nipo.users'))}
              <Space direction="vertical" style={{ width: '100%' }}>
                {users.map((u, i) => (
                  <Space key={i} wrap>
                    <Input
                      aria-label={t('pages.nipo.userName')}
                      value={u.name}
                      placeholder="user1"
                      style={{ width: 160 }}
                      onChange={(e) => {
                        const next = [...users];
                        next[i] = { ...next[i], name: e.target.value };
                        patch({ users: next });
                      }}
                    />
                    <Input
                      aria-label={t('pages.nipo.userLimit')}
                      value={u.limit}
                      placeholder="2GB"
                      style={{ width: 120 }}
                      onChange={(e) => {
                        const next = [...users];
                        next[i] = { ...next[i], limit: e.target.value };
                        patch({ users: next });
                      }}
                    />
                    <Switch
                      aria-label={t('pages.nipo.userEnabled')}
                      checked={u.enabled !== false}
                      onChange={(v) => {
                        const next = [...users];
                        next[i] = { ...next[i], enabled: v };
                        patch({ users: next });
                      }}
                    />
                    <Button
                      danger
                      icon={<DeleteOutlined aria-hidden />}
                      onClick={() => patch({ users: users.filter((_, j) => j !== i) })}
                    />
                  </Space>
                ))}
                <Button
                  icon={<PlusOutlined aria-hidden />}
                  onClick={() =>
                    patch({ users: [...users, { name: '', limit: '', enabled: true }] })
                  }
                >
                  {t('pages.nipo.addUser')}
                </Button>
                <Typography.Text type="secondary">{t('pages.nipo.usersHint')}</Typography.Text>
              </Space>
            </div>
          ) : (
            <div>
              {label(t('pages.nipo.token'))}
              <Input.Password
                aria-label={t('pages.nipo.token')}
                value={secret.token ?? ''}
                placeholder={t('pages.nipo.tokenPlaceholder')}
                onChange={(e) => setSecret({ ...secret, token: e.target.value })}
              />
              <Typography.Text type="secondary">{t('pages.nipo.tokenHint')}</Typography.Text>
            </div>
          )}
          <Divider>{t('pages.nipo.advanced')}</Divider>
          <div>
            {label(t('pages.nipo.userAgent'))}
            <Input
              aria-label={t('pages.nipo.userAgent')}
              value={spec.userAgent}
              onChange={(e) => patch({ userAgent: e.target.value })}
            />
          </div>
          {spec.role === 'exit' && (
            <>
              <Space wrap>
                <div>
                  {label(t('pages.nipo.resetDay'))}
                  <br />
                  <InputNumber
                    aria-label={t('pages.nipo.resetDay')}
                    value={spec.usageResetDay}
                    min={1}
                    max={28}
                    onChange={(v) => patch({ usageResetDay: v ?? 1 })}
                  />
                </div>
              </Space>
              <div>
                {label(t('pages.nipo.tlsCert'))}
                <Input
                  aria-label={t('pages.nipo.tlsCert')}
                  value={spec.tlsCertFile}
                  placeholder="/etc/nipo/profiles/cert.crt"
                  onChange={(e) => patch({ tlsCertFile: e.target.value })}
                />
              </div>
              <div>
                {label(t('pages.nipo.tlsKey'))}
                <Input
                  aria-label={t('pages.nipo.tlsKey')}
                  value={spec.tlsKeyFile}
                  placeholder="/etc/nipo/profiles/cert.key"
                  onChange={(e) => patch({ tlsKeyFile: e.target.value })}
                />
                <Typography.Text type="secondary">{t('pages.nipo.tlsHint')}</Typography.Text>
              </div>
            </>
          )}
        </Space>
      </Modal>

      <Modal
        open={!!pairingProfile}
        title={t('pages.nipo.pairingTitle')}
        footer={[
          <Button
            key="copy"
            type="primary"
            icon={<CopyOutlined aria-hidden />}
            disabled={!pairingCode}
            onClick={() => copy(pairingCode)}
          >
            {t('pages.nipo.copy')}
          </Button>,
          <Button key="close" onClick={() => setPairingProfile(null)}>
            {t('close')}
          </Button>,
        ]}
        onCancel={() => setPairingProfile(null)}
      >
        <Space direction="vertical" style={{ width: '100%' }}>
          <Alert type="warning" showIcon message={t('pages.nipo.pairingWarning')} />
          <div>
            {label(t('pages.nipo.pairingUser'))}
            <br />
            <Select
              aria-label={t('pages.nipo.pairingUser')}
              value={pairingUser}
              style={{ width: 220 }}
              options={(pairingProfile?.spec.users ?? []).map((u) => ({
                value: u.name,
                label: u.name,
              }))}
              onChange={onPairingUser}
            />
          </div>
          <Input.TextArea
            aria-label={t('pages.nipo.pairing')}
            value={pairingCode}
            readOnly
            rows={4}
          />
        </Space>
      </Modal>

      <Modal
        open={importOpen}
        title={t('pages.nipo.importTitle')}
        okText={t('pages.nipo.import')}
        cancelText={t('cancel')}
        onCancel={() => setImportOpen(false)}
        onOk={onImport}
      >
        <Space direction="vertical" style={{ width: '100%' }}>
          <Input
            aria-label={t('pages.nipo.name')}
            value={importName}
            placeholder={t('pages.nipo.name')}
            onChange={(e) => setImportName(e.target.value)}
          />
          <Input.TextArea
            aria-label="xuinipo1-..."
            value={importCode}
            rows={4}
            placeholder="xuinipo1-... / nipovpn://..."
            onChange={(e) => setImportCode(e.target.value)}
          />
        </Space>
      </Modal>

      <Modal
        open={!!exportProfile}
        title={t('pages.nipo.exportTitle')}
        width={760}
        footer={[
          <Button key="generate" type="primary" loading={exportBusy} onClick={generateExport}>
            {t('pages.nipo.generate')}
          </Button>,
          <Button
            key="download"
            icon={<DownloadOutlined aria-hidden />}
            disabled={!exported}
            onClick={downloadConfig}
          >
            {t('pages.nipo.downloadConfig')}
          </Button>,
          <Button key="close" onClick={() => setExportProfile(null)}>
            {t('close')}
          </Button>,
        ]}
        onCancel={() => setExportProfile(null)}
      >
        <Space direction="vertical" size="middle" style={{ width: '100%' }}>
          <Alert type="warning" showIcon message={t('pages.nipo.exportWarning')} />
          <Typography.Text>{t('pages.nipo.exportSteps', { port: agentPort })}</Typography.Text>
          <Space wrap>
            <Typography.Link
              href="https://github.com/MortezaBashsiz/nipovpn/releases"
              target="_blank"
              rel="noreferrer"
            >
              {t('pages.nipo.pcDownloadClient')}
            </Typography.Link>
            <Typography.Link
              href="https://github.com/MortezaBashsiz/nipovpn-android"
              target="_blank"
              rel="noreferrer"
            >
              {t('pages.nipo.androidApp')}
            </Typography.Link>
          </Space>
          {exportProfile?.spec.role === 'exit' && (
            <div>
              {label(t('pages.nipo.exportUser'))}
              <br />
              <Select
                aria-label={t('pages.nipo.exportUser')}
                value={exportUser}
                style={{ width: 220 }}
                options={(exportProfile.spec.users ?? []).map((u) => ({
                  value: u.name,
                  label: u.name,
                }))}
                onChange={(v) => {
                  setExportUser(v);
                  setExported(null);
                }}
              />
            </div>
          )}
          {exportProfile?.spec.role === 'entry' && (
            <Typography.Text type="secondary">{t('pages.nipo.exportEntryHint')}</Typography.Text>
          )}
          <div>
            {label(t('pages.nipo.agentPort'))}
            <br />
            <InputNumber
              aria-label={t('pages.nipo.agentPort')}
              value={agentPort}
              min={1}
              max={65535}
              onChange={(v) => {
                setAgentPort(v ?? 8080);
                setExported(null);
              }}
            />
          </div>
          {exported && (
            <>
              <div>
                {label(t('pages.nipo.shareUrl'))}
                <Space align="start" wrap>
                  <QRCode value={exported.shareUrl} size={180} />
                  <Space direction="vertical">
                    <Input.TextArea
                      aria-label={t('pages.nipo.shareUrl')}
                      value={exported.shareUrl}
                      readOnly
                      rows={5}
                      style={{ width: 420 }}
                    />
                    <Button
                      icon={<CopyOutlined aria-hidden />}
                      onClick={() => copy(exported.shareUrl)}
                    >
                      {t('pages.nipo.copy')}
                    </Button>
                    <Typography.Text type="secondary">
                      {t('pages.nipo.shareUrlHint')}
                    </Typography.Text>
                  </Space>
                </Space>
              </div>
              <Input.TextArea
                aria-label={t('pages.nipo.export')}
                value={exported.config}
                readOnly
                rows={14}
              />
            </>
          )}
        </Space>
      </Modal>

      <Modal
        open={!!logs}
        title={t('pages.nipo.logs')}
        width={860}
        footer={null}
        onCancel={() => setLogs('')}
      >
        <pre style={{ maxHeight: 480, overflow: 'auto', whiteSpace: 'pre-wrap' }}>{logs}</pre>
      </Modal>
    </Space>
  );
}
