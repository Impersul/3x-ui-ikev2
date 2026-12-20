import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import {
  Alert,
  Badge,
  Button,
  Card,
  Col,
  Empty,
  Input,
  InputNumber,
  Modal,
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
  fetchExtLogs,
  fetchExtPairing,
  importExtPreview,
  testExt,
  useExtEnvQuery,
  useExtMutations,
  useExtTunnelQuery,
  type ExtKind,
  type ExtRecord,
  type ExtSecret,
  type ExtSpec,
} from '@/api/queries/useExtTunnelQuery';

function defaultSpec(kind: ExtKind): ExtSpec {
  return {
    kind,
    name: kind === 'wattunnel' ? 'wat-main' : 'rakhsh-main',
    role: 'exit',
    peerHost: '',
    carrierPort: kind === 'wattunnel' ? 18443 : 17000,
    transports: kind === 'wattunnel' ? ['tcp'] : ['wss'],
    reverse: false,
    bondMode: 'balanced',
    lanes: 4,
    resume: true,
    sni: kind === 'rakhsh' ? 'www.cloudflare.com' : '',
    wsPath: '/live',
    fakeSni: '',
    udpDns: false,
    ech: 'off',
    forwards: [{ listen: kind === 'wattunnel' ? 2097 : 2098, target: 2095 }],
    metricsPort: 0,
    maxMbps: 0,
  };
}

export default function ExtTunnelSection({ kind }: { kind: ExtKind }) {
  const { t } = useTranslation();
  const tk = (k: string) =>
    kind === 'wattunnel' ? t('pages.wattunnel.' + k) : t('pages.rakhsh.' + k);
  const [modal, modalContextHolder] = Modal.useModal();
  const [messageApi, messageContextHolder] = message.useMessage();
  const { profiles, refetch } = useExtTunnelQuery(kind);
  const { data: env } = useExtEnvQuery(kind);
  const { create, update, remove, service } = useExtMutations(kind);

  const [formOpen, setFormOpen] = useState(false);
  const [editing, setEditing] = useState<ExtRecord | null>(null);
  const [spec, setSpec] = useState<ExtSpec>(defaultSpec(kind));
  const [secret, setSecret] = useState<ExtSecret | undefined>(undefined);
  const [saving, setSaving] = useState(false);
  const [busy, setBusy] = useState('');
  const [pairingCode, setPairingCode] = useState('');
  const [importOpen, setImportOpen] = useState(false);
  const [importCode, setImportCode] = useState('');
  const [importName, setImportName] = useState(kind === 'wattunnel' ? 'wat-main' : 'rakhsh-main');
  const [logs, setLogs] = useState('');

  const patch = (p: Partial<ExtSpec>) => setSpec((s) => ({ ...s, ...p }));
  const forward = spec.forwards?.[0] ?? { listen: 2097, target: 2095 };
  const patchForward = (p: Partial<typeof forward>) => patch({ forwards: [{ ...forward, ...p }] });

  const openCreate = () => {
    setEditing(null);
    setSpec(defaultSpec(kind));
    setSecret(undefined);
    setFormOpen(true);
  };
  const openEdit = (profile: ExtRecord) => {
    setEditing(profile);
    setSpec({ ...defaultSpec(kind), ...profile.spec });
    setSecret(undefined);
    setFormOpen(true);
  };
  const onSave = async () => {
    setSaving(true);
    try {
      const msg = editing
        ? await update({ id: editing.id, spec, secret })
        : await create({ spec, secret });
      if (msg?.success) {
        setFormOpen(false);
        messageApi.success(tk(editing ? 'toasts.update' : 'toasts.add'));
      }
    } finally {
      setSaving(false);
    }
  };
  const onService = async (profile: ExtRecord, action: string) => {
    setBusy(`${profile.id}-${action}`);
    try {
      const msg = await service({ id: profile.id, action });
      if (msg?.success) refetch();
    } finally {
      setBusy('');
    }
  };
  const onTest = async (profile: ExtRecord) => {
    setBusy(`${profile.id}-test`);
    try {
      const msg = await testExt(kind, profile.id);
      if (msg?.success) {
        modal.info({ title: tk('test'), content: String(msg.obj ?? msg.msg ?? '') });
        refetch();
      }
    } finally {
      setBusy('');
    }
  };
  const showPairing = async (profile: ExtRecord) => {
    const code = await fetchExtPairing(kind, profile.id).catch(() => '');
    if (code) setPairingCode(code);
  };
  const showLogs = async (profile: ExtRecord) => {
    const text = await fetchExtLogs(kind, profile.id).catch(() => '');
    setLogs(text || tk('empty'));
  };
  const onImport = async () => {
    try {
      const preview = await importExtPreview(kind, importCode.trim(), importName.trim());
      setEditing(null);
      setSpec({ ...defaultSpec(kind), ...preview.spec });
      setSecret(preview.secret);
      setImportOpen(false);
      setFormOpen(true);
    } catch (e) {
      messageApi.error(e instanceof Error ? e.message : tk('toasts.import'));
    }
  };
  const onDelete = (profile: ExtRecord) => {
    modal.confirm({
      title: tk('deleteConfirm'),
      onOk: async () => {
        await remove(profile.id);
        refetch();
      },
    });
  };
  const copy = async (text: string) => {
    await navigator.clipboard.writeText(text).catch(() => undefined);
    messageApi.success(tk('copied'));
  };

  return (
    <Card
      title={tk('title')}
      extra={
        <Space>
          <Button icon={<ImportOutlined aria-hidden />} onClick={() => setImportOpen(true)}>
            {tk('import')}
          </Button>
          <Button type="primary" icon={<PlusOutlined aria-hidden />} onClick={openCreate}>
            {tk('create')}
          </Button>
        </Space>
      }
    >
      {modalContextHolder}
      {messageContextHolder}
      <Space direction="vertical" style={{ width: '100%' }} size="middle">
        <Alert type="info" showIcon message={tk('hint')} description={tk('limits')} />
        {env && !env.installed && <Alert type="warning" showIcon message={tk('notInstalled')} />}
        {env?.installed && (
          <Typography.Text type="secondary">
            {tk('installedVersion').replace('{version}', env.version || env.pinned)}
          </Typography.Text>
        )}
        {profiles.length === 0 ? (
          <Empty description={tk('empty')} />
        ) : (
          <Row gutter={[16, 16]}>
            {profiles.map((profile) => (
              <Col key={profile.id} xs={24} lg={12}>
                <Card size="small" title={profile.name}>
                  <Space direction="vertical" style={{ width: '100%' }}>
                    <Space wrap>
                      <Tag>{profile.spec.role === 'exit' ? tk('roleExit') : tk('roleEntry')}</Tag>
                      {(profile.spec.transports ?? []).map((tr) => (
                        <Tag key={tr}>{tr}</Tag>
                      ))}
                      <Badge
                        status={
                          profile.status?.healthy
                            ? 'success'
                            : profile.enabled
                              ? 'warning'
                              : 'default'
                        }
                        text={profile.status?.detail || profile.status?.service || ''}
                      />
                    </Space>
                    <Typography.Text type="secondary">
                      {tk('summary')
                        .replace('{carrier}', String(profile.spec.carrierPort ?? ''))
                        .replace('{listen}', String(profile.spec.forwards?.[0]?.listen ?? ''))
                        .replace('{target}', String(profile.spec.forwards?.[0]?.target ?? ''))}
                      {profile.status?.ramMb ? ` · RAM ${profile.status.ramMb.toFixed(0)} MB` : ''}
                      {profile.status?.cpuPct ? ` · CPU ${profile.status.cpuPct.toFixed(1)}%` : ''}
                    </Typography.Text>
                    <Space wrap>
                      {profile.enabled ? (
                        <Button
                          size="small"
                          icon={<PoweroffOutlined aria-hidden />}
                          loading={busy === `${profile.id}-stop`}
                          onClick={() => onService(profile, 'stop')}
                        >
                          {tk('stop')}
                        </Button>
                      ) : (
                        <Button
                          size="small"
                          icon={<PlayCircleOutlined aria-hidden />}
                          loading={busy === `${profile.id}-start`}
                          onClick={() => onService(profile, 'start')}
                        >
                          {tk('start')}
                        </Button>
                      )}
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
                      <Button
                        size="small"
                        icon={<EditOutlined aria-hidden />}
                        onClick={() => openEdit(profile)}
                      >
                        {tk('edit')}
                      </Button>
                      {profile.spec.role === 'exit' && (
                        <Button
                          size="small"
                          icon={<ShareAltOutlined aria-hidden />}
                          onClick={() => showPairing(profile)}
                        >
                          {tk('pairing')}
                        </Button>
                      )}
                      <Button
                        size="small"
                        icon={<FileTextOutlined aria-hidden />}
                        onClick={() => showLogs(profile)}
                      >
                        {tk('logs')}
                      </Button>
                      <Button
                        size="small"
                        danger
                        icon={<DeleteOutlined aria-hidden />}
                        onClick={() => onDelete(profile)}
                      >
                        {tk('delete')}
                      </Button>
                    </Space>
                  </Space>
                </Card>
              </Col>
            ))}
          </Row>
        )}
      </Space>

      <Modal
        open={formOpen}
        title={tk('formTitle')}
        onCancel={() => setFormOpen(false)}
        onOk={onSave}
        confirmLoading={saving}
        width={720}
      >
        <Space direction="vertical" style={{ width: '100%' }} size="middle">
          <Alert
            type="info"
            showIcon
            message={spec.role === 'exit' ? tk('exitHint') : tk('entryHint')}
          />
          <Row gutter={12}>
            <Col span={12}>
              <Typography.Text>{tk('name')}</Typography.Text>
              <Input
                aria-label={tk('name')}
                value={spec.name}
                onChange={(e) => patch({ name: e.target.value })}
              />
            </Col>
            <Col span={12}>
              <Typography.Text>{tk('role')}</Typography.Text>
              <Radio.Group
                aria-label={tk('role')}
                value={spec.role}
                onChange={(e) => patch({ role: e.target.value })}
                style={{ display: 'block' }}
              >
                <Radio value="exit">{tk('roleExit')}</Radio>
                <Radio value="entry">{tk('roleEntry')}</Radio>
              </Radio.Group>
            </Col>
          </Row>
          <Row gutter={12}>
            <Col span={12}>
              <Typography.Text>{tk('peerHost')}</Typography.Text>
              <Input
                aria-label={tk('peerHost')}
                value={spec.peerHost ?? ''}
                placeholder="203.0.113.10"
                onChange={(e) => patch({ peerHost: e.target.value })}
              />
            </Col>
            <Col span={12}>
              <Typography.Text>{tk('carrierPort')}</Typography.Text>
              <InputNumber
                style={{ width: '100%' }}
                min={1}
                max={65535}
                aria-label={tk('carrierPort')}
                value={spec.carrierPort}
                onChange={(v) => patch({ carrierPort: Number(v ?? 0) })}
              />
            </Col>
          </Row>
          <div>
            <Typography.Text>{tk('transports')}</Typography.Text>
            <Select
              mode="multiple"
              tagRender={selectTagRender}
              aria-label={tk('transports')}
              style={{ width: '100%' }}
              value={spec.transports ?? []}
              options={(env?.transports ?? []).map((tr) => ({ value: tr, label: tr }))}
              onChange={(v) => patch({ transports: v })}
            />
            <Typography.Text type="secondary">{tk('transportsHint')}</Typography.Text>
          </div>
          <Row gutter={12}>
            <Col span={8}>
              <Typography.Text>{tk('forwardListen')}</Typography.Text>
              <InputNumber
                style={{ width: '100%' }}
                min={1}
                max={65535}
                aria-label={tk('forwardListen')}
                value={forward.listen}
                onChange={(v) => patchForward({ listen: Number(v ?? 0) })}
              />
            </Col>
            <Col span={8}>
              <Typography.Text>{tk('forwardTarget')}</Typography.Text>
              <InputNumber
                style={{ width: '100%' }}
                min={1}
                max={65535}
                aria-label={tk('forwardTarget')}
                value={forward.target}
                onChange={(v) => patchForward({ target: Number(v ?? 0) })}
              />
            </Col>
            <Col span={8}>
              <Typography.Text>{tk('forwardProto')}</Typography.Text>
              <Select
                style={{ width: '100%' }}
                aria-label={tk('forwardProto')}
                value={forward.both ? 'both' : forward.udp ? 'udp' : 'tcp'}
                options={[
                  { value: 'tcp', label: 'TCP' },
                  { value: 'udp', label: 'UDP' },
                  { value: 'both', label: 'TCP+UDP' },
                ]}
                onChange={(v) => patchForward({ udp: v === 'udp', both: v === 'both' })}
              />
            </Col>
          </Row>
          <Row gutter={12}>
            <Col span={8}>
              <Typography.Text>{tk('sni')}</Typography.Text>
              <Input
                aria-label={tk('sni')}
                value={spec.sni ?? ''}
                onChange={(e) => patch({ sni: e.target.value })}
              />
            </Col>
            <Col span={8}>
              <Typography.Text>{tk('wsPath')}</Typography.Text>
              <Input
                aria-label={tk('wsPath')}
                value={spec.wsPath ?? ''}
                onChange={(e) => patch({ wsPath: e.target.value })}
              />
            </Col>
            <Col span={8}>
              <Typography.Text>{tk('lanes')}</Typography.Text>
              <InputNumber
                style={{ width: '100%' }}
                min={1}
                max={16}
                aria-label={tk('lanes')}
                value={spec.lanes}
                onChange={(v) => patch({ lanes: Number(v ?? 4) })}
              />
            </Col>
          </Row>
          <Space wrap size="large">
            <span>
              {tk('reverse')}{' '}
              <Switch
                aria-label={tk('reverse')}
                checked={!!spec.reverse}
                onChange={(v) => patch({ reverse: v })}
              />
            </span>
            {kind === 'rakhsh' && (
              <span>
                {tk('resume')}{' '}
                <Switch
                  aria-label={tk('resume')}
                  checked={!!spec.resume}
                  onChange={(v) => patch({ resume: v })}
                />
              </span>
            )}
            {kind === 'wattunnel' && (
              <span>
                {tk('udpDns')}{' '}
                <Switch
                  aria-label={tk('udpDns')}
                  checked={!!spec.udpDns}
                  onChange={(v) => patch({ udpDns: v })}
                />
              </span>
            )}
          </Space>
          {kind === 'wattunnel' && (
            <Row gutter={12}>
              <Col span={8}>
                <Typography.Text>{tk('bondMode')}</Typography.Text>
                <Select
                  style={{ width: '100%' }}
                  aria-label={tk('bondMode')}
                  value={spec.bondMode}
                  options={['balanced', 'active-backup', 'replicate', 'adaptive'].map((v) => ({
                    value: v,
                    label: v,
                  }))}
                  onChange={(v) => patch({ bondMode: v })}
                />
              </Col>
              <Col span={8}>
                <Typography.Text>{tk('fakeSni')}</Typography.Text>
                <Input
                  aria-label={tk('fakeSni')}
                  value={spec.fakeSni ?? ''}
                  onChange={(e) => patch({ fakeSni: e.target.value })}
                />
              </Col>
              <Col span={8}>
                <Typography.Text>{tk('ech')}</Typography.Text>
                <Select
                  style={{ width: '100%' }}
                  aria-label={tk('ech')}
                  value={spec.ech ?? 'off'}
                  options={['off', 'auto', 'ladder'].map((v) => ({ value: v, label: v }))}
                  onChange={(v) => patch({ ech: v })}
                />
              </Col>
            </Row>
          )}
        </Space>
      </Modal>

      <Modal
        open={importOpen}
        title={tk('importTitle')}
        onCancel={() => setImportOpen(false)}
        onOk={onImport}
      >
        <Space direction="vertical" style={{ width: '100%' }}>
          <Typography.Text type="secondary">{tk('importHint')}</Typography.Text>
          <Input
            aria-label={tk('name')}
            value={importName}
            onChange={(e) => setImportName(e.target.value)}
          />
          <Input.TextArea
            aria-label={tk('importTitle')}
            rows={5}
            value={importCode}
            onChange={(e) => setImportCode(e.target.value)}
          />
        </Space>
      </Modal>

      <Modal
        open={!!pairingCode}
        title={tk('pairingTitle')}
        onCancel={() => setPairingCode('')}
        footer={[
          <Button key="copy" icon={<CopyOutlined aria-hidden />} onClick={() => copy(pairingCode)}>
            {tk('copy')}
          </Button>,
          <Button key="close" onClick={() => setPairingCode('')}>
            {tk('close')}
          </Button>,
        ]}
      >
        <Alert type="warning" showIcon message={tk('pairingHint')} style={{ marginBottom: 12 }} />
        <Input.TextArea aria-label={tk('pairingTitle')} rows={5} readOnly value={pairingCode} />
      </Modal>

      <Modal
        open={!!logs}
        title={tk('logs')}
        onCancel={() => setLogs('')}
        footer={<Button onClick={() => setLogs('')}>{tk('close')}</Button>}
        width={860}
      >
        <pre style={{ whiteSpace: 'pre-wrap', maxHeight: 480, overflow: 'auto' }}>{logs}</pre>
      </Modal>
    </Card>
  );
}
