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
  LinkOutlined,
  PlayCircleOutlined,
  PlusOutlined,
  PoweroffOutlined,
  ReloadOutlined,
  ShareAltOutlined,
  ThunderboltOutlined,
} from '@ant-design/icons';

import {
  fetchVlessReverseClientLink,
  fetchVlessReverseLogs,
  fetchVlessReversePairing,
  importVlessReversePreview,
  testVlessReverse,
  useVlessReverseEnvQuery,
  useVlessReverseMutations,
  useVlessReverseQuery,
  type VlessReverseRecord,
  type VlessReverseSecret,
  type VlessReverseSpec,
} from '@/api/queries/useVlessReverseQuery';

function defaultSpec(env?: {
  suggestedReversePort: number;
  suggestedUserPort: number;
}): VlessReverseSpec {
  return {
    name: 'vless-rev',
    role: 'entry',
    reversePort: env?.suggestedReversePort ?? 8443,
    userPort: env?.suggestedUserPort ?? 443,
    transport: 'tcp',
    entryHost: '',
    reverseAddress: '',
    reverseSni: '',
    userAddress: '',
    userSni: '',
    userHost: '',
    path: '/',
    certFile: '',
    keyFile: '',
    reverseTag: '',
  };
}

export default function VlessReverseSection() {
  const { t } = useTranslation();
  const tk = (k: string) => t('pages.vlessReverse.' + k);
  const [modal, modalContextHolder] = Modal.useModal();
  const [messageApi, messageContextHolder] = message.useMessage();
  const { profiles, refetch } = useVlessReverseQuery();
  const { data: env } = useVlessReverseEnvQuery();
  const { create, update, remove, service } = useVlessReverseMutations();

  const [formOpen, setFormOpen] = useState(false);
  const [editing, setEditing] = useState<VlessReverseRecord | null>(null);
  const [spec, setSpec] = useState<VlessReverseSpec>(defaultSpec());
  const [secret, setSecret] = useState<VlessReverseSecret | undefined>(undefined);
  const [saving, setSaving] = useState(false);
  const [busy, setBusy] = useState('');
  const [pairingCode, setPairingCode] = useState('');
  const [clientLink, setClientLink] = useState('');
  const [importOpen, setImportOpen] = useState(false);
  const [importCode, setImportCode] = useState('');
  const [importName, setImportName] = useState('vless-rev');
  const [logs, setLogs] = useState('');

  const patch = (p: Partial<VlessReverseSpec>) => setSpec((s) => ({ ...s, ...p }));

  const openCreate = () => {
    setEditing(null);
    setSpec(defaultSpec(env));
    setSecret(undefined);
    setFormOpen(true);
  };
  const openEdit = (profile: VlessReverseRecord) => {
    setEditing(profile);
    setSpec({ ...defaultSpec(env), ...profile.spec });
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
  const onService = async (profile: VlessReverseRecord, action: string) => {
    setBusy(`${profile.id}-${action}`);
    try {
      const msg = await service({ id: profile.id, action });
      if (msg?.success) refetch();
    } finally {
      setBusy('');
    }
  };
  const onTest = async (profile: VlessReverseRecord) => {
    setBusy(`${profile.id}-test`);
    try {
      const msg = await testVlessReverse(profile.id);
      if (msg?.success) {
        modal.info({ title: tk('test'), content: String(msg.obj ?? msg.msg ?? '') });
        refetch();
      }
    } finally {
      setBusy('');
    }
  };
  const showPairing = async (profile: VlessReverseRecord) => {
    const code = await fetchVlessReversePairing(profile.id).catch(() => '');
    if (code) setPairingCode(code);
  };
  const showClientLink = async (profile: VlessReverseRecord) => {
    const link = await fetchVlessReverseClientLink(profile.id).catch(() => '');
    if (link) setClientLink(link);
  };
  const showLogs = async (profile: VlessReverseRecord) => {
    const text = await fetchVlessReverseLogs(profile.id).catch(() => '');
    setLogs(text || tk('empty'));
  };
  const onImport = async () => {
    try {
      const preview = await importVlessReversePreview(importCode.trim(), importName.trim());
      setEditing(null);
      setSpec({ ...defaultSpec(env), ...preview.spec });
      setSecret(preview.secret);
      setImportOpen(false);
      setFormOpen(true);
    } catch (e) {
      messageApi.error(e instanceof Error ? e.message : tk('toasts.import'));
    }
  };
  const onDelete = (profile: VlessReverseRecord) => {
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

  const textField = (key: string, field: keyof VlessReverseSpec, placeholder = '') => (
    <div>
      <Typography.Text>{tk(key)}</Typography.Text>
      <Input
        aria-label={tk(key)}
        value={String(spec[field] ?? '')}
        placeholder={placeholder}
        onChange={(e) => patch({ [field]: e.target.value } as Partial<VlessReverseSpec>)}
      />
    </div>
  );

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
        {profiles.length === 0 ? (
          <Empty description={tk('empty')} />
        ) : (
          <Row gutter={[16, 16]}>
            {profiles.map((profile) => (
              <Col key={profile.id} xs={24} lg={12}>
                <Card size="small" title={profile.name}>
                  <Space direction="vertical" style={{ width: '100%' }}>
                    <Space wrap>
                      <Tag>{profile.spec.role === 'entry' ? tk('roleEntry') : tk('roleExit')}</Tag>
                      <Tag>{profile.spec.transport}</Tag>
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
                        .replace('{reverse}', String(profile.spec.reversePort))
                        .replace('{user}', String(profile.spec.userPort))}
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
                      {profile.spec.role === 'entry' && (
                        <Button
                          size="small"
                          icon={<ShareAltOutlined aria-hidden />}
                          onClick={() => showPairing(profile)}
                        >
                          {tk('pairing')}
                        </Button>
                      )}
                      {profile.spec.role === 'entry' && (
                        <Button
                          size="small"
                          icon={<LinkOutlined aria-hidden />}
                          onClick={() => showClientLink(profile)}
                        >
                          {tk('clientLink')}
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
            message={spec.role === 'entry' ? tk('entryHint') : tk('exitHint')}
          />
          <Row gutter={12}>
            <Col span={12}>{textField('name', 'name')}</Col>
            <Col span={12}>
              <Typography.Text>{tk('role')}</Typography.Text>
              <Radio.Group
                aria-label={tk('role')}
                value={spec.role}
                onChange={(e) => patch({ role: e.target.value })}
                style={{ display: 'block' }}
              >
                <Radio value="entry">{tk('roleEntry')}</Radio>
                <Radio value="exit">{tk('roleExit')}</Radio>
              </Radio.Group>
            </Col>
          </Row>
          <Row gutter={12}>
            <Col span={12}>{textField('entryHost', 'entryHost', 'entry.example.com')}</Col>
            <Col span={12}>
              <Typography.Text>{tk('transport')}</Typography.Text>
              <Select
                style={{ width: '100%' }}
                aria-label={tk('transport')}
                value={spec.transport}
                options={[
                  { value: 'tcp', label: 'TCP TLS' },
                  { value: 'ws', label: 'WS TLS' },
                  { value: 'xhttp', label: 'XHTTP TLS' },
                ]}
                onChange={(v) => patch({ transport: v })}
              />
            </Col>
          </Row>
          <Row gutter={12}>
            <Col span={12}>
              <Typography.Text>{tk('reversePort')}</Typography.Text>
              <InputNumber
                style={{ width: '100%' }}
                min={1}
                max={65535}
                aria-label={tk('reversePort')}
                value={spec.reversePort}
                onChange={(v) => patch({ reversePort: Number(v ?? 0) })}
              />
            </Col>
            <Col span={12}>
              <Typography.Text>{tk('userPort')}</Typography.Text>
              <InputNumber
                style={{ width: '100%' }}
                min={1}
                max={65535}
                aria-label={tk('userPort')}
                value={spec.userPort}
                onChange={(v) => patch({ userPort: Number(v ?? 0) })}
              />
            </Col>
          </Row>
          <Typography.Text type="secondary">{tk('portsHint')}</Typography.Text>
          <Row gutter={12}>
            <Col span={12}>{textField('userAddress', 'userAddress', 'edge.example.com')}</Col>
            <Col span={12}>{textField('userSni', 'userSni')}</Col>
          </Row>
          <Row gutter={12}>
            <Col span={12}>{textField('reverseAddress', 'reverseAddress')}</Col>
            <Col span={12}>{textField('reverseSni', 'reverseSni')}</Col>
          </Row>
          <Row gutter={12}>
            <Col span={12}>{textField('userHost', 'userHost')}</Col>
            <Col span={12}>{textField('path', 'path', '/')}</Col>
          </Row>
          {spec.role === 'entry' && (
            <Row gutter={12}>
              <Col span={12}>{textField('certFile', 'certFile', '/etc/x-ui/cert.pem')}</Col>
              <Col span={12}>{textField('keyFile', 'keyFile', '/etc/x-ui/key.pem')}</Col>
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
          <Alert type="warning" showIcon message={tk('importHint')} />
          <Input
            aria-label={tk('name')}
            value={importName}
            onChange={(e) => setImportName(e.target.value)}
          />
          <Input.TextArea
            aria-label={tk('import')}
            rows={5}
            value={importCode}
            onChange={(e) => setImportCode(e.target.value)}
          />
        </Space>
      </Modal>

      <Modal
        open={pairingCode !== ''}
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
        <Space direction="vertical" style={{ width: '100%' }}>
          <Alert type="warning" showIcon message={tk('pairingHint')} />
          <Input.TextArea aria-label={tk('pairing')} rows={5} readOnly value={pairingCode} />
        </Space>
      </Modal>

      <Modal
        open={clientLink !== ''}
        title={tk('clientLink')}
        onCancel={() => setClientLink('')}
        footer={[
          <Button key="copy" icon={<CopyOutlined aria-hidden />} onClick={() => copy(clientLink)}>
            {tk('copy')}
          </Button>,
          <Button key="close" onClick={() => setClientLink('')}>
            {tk('close')}
          </Button>,
        ]}
      >
        <Input.TextArea aria-label={tk('clientLink')} rows={4} readOnly value={clientLink} />
      </Modal>

      <Modal
        open={logs !== ''}
        title={tk('logs')}
        onCancel={() => setLogs('')}
        footer={null}
        width={860}
      >
        <pre style={{ whiteSpace: 'pre-wrap' }}>{logs}</pre>
      </Modal>
    </Card>
  );
}
