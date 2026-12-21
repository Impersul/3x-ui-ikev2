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
  Popover,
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
  LinkOutlined,
  PlayCircleOutlined,
  PlusOutlined,
  PoweroffOutlined,
  QuestionCircleOutlined,
  ReloadOutlined,
  SafetyCertificateOutlined,
  ShareAltOutlined,
  ThunderboltOutlined,
} from '@ant-design/icons';

import {
  exportVlessReverseSsl,
  fetchVlessReverseClientLink,
  fetchVlessReverseLogs,
  fetchVlessReversePairing,
  fetchVlessReverseSslStatus,
  importVlessReversePreview,
  importVlessReverseSsl,
  issueVlessReverseSsl,
  renewVlessReverseSsl,
  testVlessReverse,
  useVlessReverseEnvQuery,
  useVlessReverseMutations,
  useVlessReverseQuery,
  verifyVlessReverseSsl,
  type VlessReverseRecord,
  type VlessReverseSecret,
  type VlessReverseSpec,
  type VlessReverseSslMethod,
  type VlessReverseSslResult,
  type VlessReverseSslTxtRecord,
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
    sslDomain: '',
    sslMethod: 'existing',
    sslEmail: '',
    certExpiry: 0,
    certIssuer: '',
    reverseTag: '',
  };
}

function sslStatusText(tk: (k: string) => string, expiry?: number, issuer?: string): string | null {
  if (!expiry) return null;
  const days = Math.max(0, Math.ceil((expiry * 1000 - Date.now()) / 86_400_000));
  return tk('ssl.statusLine')
    .replace('{date}', new Date(expiry * 1000).toLocaleDateString())
    .replace('{days}', String(days))
    .replace('{issuer}', issuer || '-');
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

function HelpLabel({ label, help, ariaLabel }: { label: string; help: string; ariaLabel: string }) {
  return (
    <Space size={2} align="center">
      <Typography.Text>{label}</Typography.Text>
      <HelpIcon ariaLabel={ariaLabel} help={help} />
    </Space>
  );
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
  // SSL form-only state. Secrets (token/passwords/PEM/code) live only
  // while the form/modal is open and are cleared after each use/close.
  const [sslBusy, setSslBusy] = useState('');
  const [arvanToken, setArvanToken] = useState('');
  const [sslWildcard, setSslWildcard] = useState(false);
  const [sslZone, setSslZone] = useState('');
  const [transferCode, setTransferCode] = useState('');
  const [transferPassword, setTransferPassword] = useState('');
  const [certPem, setCertPem] = useState('');
  const [keyPem, setKeyPem] = useState('');
  const [txtRecords, setTxtRecords] = useState<VlessReverseSslTxtRecord[]>([]);
  const [exportOpen, setExportOpen] = useState(false);
  const [exportDomain, setExportDomain] = useState('');
  const [exportCertFile, setExportCertFile] = useState('');
  const [exportKeyFile, setExportKeyFile] = useState('');
  const [exportPassword, setExportPassword] = useState('');
  const [exportProfileId, setExportProfileId] = useState<number | undefined>(undefined);
  const [exportCode, setExportCode] = useState('');
  const [exportExpiresAt, setExportExpiresAt] = useState(0);

  const patch = (p: Partial<VlessReverseSpec>) => setSpec((s) => ({ ...s, ...p }));

  const clearSslSecrets = () => {
    setArvanToken('');
    setTransferCode('');
    setTransferPassword('');
    setCertPem('');
    setKeyPem('');
  };
  const resetSslForm = () => {
    clearSslSecrets();
    setSslWildcard(false);
    setSslZone('');
    setTxtRecords([]);
  };

  const applySslResult = (result: VlessReverseSslResult, issuedToast: string) => {
    if (result.status === 'pending-txt') {
      setTxtRecords(result.txtRecords ?? []);
      messageApi.info(tk('ssl.pendingTxt'));
      return;
    }
    setTxtRecords([]);
    setSpec((s) => ({
      ...s,
      certFile: result.certFile ?? s.certFile,
      keyFile: result.keyFile ?? s.keyFile,
      sslDomain: result.domain ?? s.sslDomain,
      sslMethod: (result.method as VlessReverseSslMethod | undefined) ?? s.sslMethod,
      certExpiry: result.expiry ?? s.certExpiry,
      certIssuer: result.issuer ?? s.certIssuer,
    }));
    messageApi.success(issuedToast);
    refetch();
  };

  const sslError = (e: unknown) =>
    messageApi.error(e instanceof Error && e.message ? e.message : tk('ssl.failed'));

  const onSslIssue = async () => {
    const method = spec.sslMethod === 'manual' ? 'manual' : 'arvan';
    setSslBusy('issue');
    try {
      const result = await issueVlessReverseSsl({
        name: spec.name,
        profileId: editing?.id,
        domain: spec.sslDomain ?? '',
        email: spec.sslEmail ?? '',
        method,
        arvanToken: method === 'arvan' ? arvanToken : undefined,
        wildcard: sslWildcard,
        zone: method === 'arvan' && sslZone ? sslZone : undefined,
      });
      applySslResult(result, tk('ssl.issued'));
    } catch (e) {
      sslError(e);
    } finally {
      setArvanToken('');
      setSslBusy('');
    }
  };
  const onSslVerify = async () => {
    setSslBusy('verify');
    try {
      applySslResult(
        await verifyVlessReverseSsl({ name: spec.name, profileId: editing?.id }),
        tk('ssl.issued'),
      );
    } catch (e) {
      sslError(e);
    } finally {
      setSslBusy('');
    }
  };
  const onSslRenew = async () => {
    setSslBusy('renew');
    try {
      applySslResult(
        await renewVlessReverseSsl({ name: spec.name, profileId: editing?.id }),
        tk('ssl.issued'),
      );
    } catch (e) {
      sslError(e);
    } finally {
      setSslBusy('');
    }
  };
  const onSslImport = async () => {
    setSslBusy('import');
    try {
      const result = await importVlessReverseSsl({
        name: spec.name,
        profileId: editing?.id,
        domain: spec.sslDomain ?? '',
        ...(spec.sslMethod === 'paste'
          ? { certPem, keyPem }
          : { transferCode: transferCode.trim(), password: transferPassword }),
      });
      applySslResult(result, tk('ssl.imported'));
    } catch (e) {
      sslError(e);
    } finally {
      clearSslSecrets();
      setSslBusy('');
    }
  };
  const onCardRenew = async (profile: VlessReverseRecord) => {
    setBusy(`${profile.id}-ssl-renew`);
    try {
      const result = await renewVlessReverseSsl({ name: profile.name, profileId: profile.id });
      if (result.status === 'pending-txt') {
        // Manual TXT renewal: open the form so TXT + Verify are visible.
        openEdit(profile);
        setTxtRecords(result.txtRecords ?? []);
        messageApi.info(tk('ssl.pendingTxt'));
      } else {
        messageApi.success(tk('ssl.issued'));
        refetch();
      }
    } catch (e) {
      sslError(e);
    } finally {
      setBusy('');
    }
  };
  const openExport = () => {
    const source = profiles.find((p) => p.spec.certFile);
    setExportDomain(source?.spec.sslDomain ?? '');
    setExportCertFile(source?.spec.certFile ?? '');
    setExportKeyFile(source?.spec.keyFile ?? '');
    setExportProfileId(source?.id);
    setExportPassword('');
    setExportCode('');
    setExportExpiresAt(0);
    setExportOpen(true);
  };
  const closeExport = () => {
    setExportOpen(false);
    setExportPassword('');
    setExportCode('');
    setExportExpiresAt(0);
  };
  const onExport = async () => {
    setSslBusy('export');
    try {
      const result = await exportVlessReverseSsl({
        domain: exportDomain,
        certFile: exportCertFile,
        keyFile: exportKeyFile,
        password: exportPassword,
        profileId: exportProfileId,
      });
      setExportCode(result.code);
      setExportExpiresAt(result.expiresAt ?? 0);
      messageApi.success(tk('ssl.exported'));
    } catch (e) {
      sslError(e);
    } finally {
      setExportPassword('');
      setSslBusy('');
    }
  };

  const openCreate = () => {
    setEditing(null);
    setSpec(defaultSpec(env));
    setSecret(undefined);
    resetSslForm();
    setFormOpen(true);
  };
  const openEdit = (profile: VlessReverseRecord) => {
    setEditing(profile);
    setSpec({ ...defaultSpec(env), ...profile.spec });
    setSecret(undefined);
    resetSslForm();
    setFormOpen(true);
    if (profile.spec.role === 'entry') {
      // Surface a pending manual TXT order / fresh expiry if present.
      fetchVlessReverseSslStatus({ name: profile.name, profileId: profile.id })
        .then((status) => {
          if (status.pending && status.txtRecords?.length) setTxtRecords(status.txtRecords);
          setSpec((s) =>
            s.name === profile.name
              ? {
                  ...s,
                  certExpiry: status.expiry ?? s.certExpiry,
                  certIssuer: status.issuer ?? s.certIssuer,
                }
              : s,
          );
        })
        .catch(() => undefined);
    }
  };
  const onSave = async () => {
    setSaving(true);
    try {
      const msg = editing
        ? await update({ id: editing.id, spec, secret })
        : await create({ spec, secret });
      if (msg?.success) {
        clearSslSecrets();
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

  const helpAria = (labelKey: string) => tk('help.aria').replace('{field}', tk(labelKey));
  const helpLabel = (labelKey: string, helpKey: string) => (
    <HelpLabel label={tk(labelKey)} help={tk(`help.${helpKey}`)} ariaLabel={helpAria(labelKey)} />
  );
  const helpIcon = (labelKey: string, helpKey: string) => (
    <HelpIcon ariaLabel={helpAria(labelKey)} help={tk(`help.${helpKey}`)} />
  );

  const textField = (
    key: string,
    field: keyof VlessReverseSpec,
    placeholder: string,
    helpKey: string,
    hintKey?: string,
  ) => (
    <div>
      {helpLabel(key, helpKey)}
      <Input
        aria-label={tk(key)}
        value={String(spec[field] ?? '')}
        placeholder={placeholder}
        onChange={(e) => patch({ [field]: e.target.value } as Partial<VlessReverseSpec>)}
      />
      {hintKey && (
        <Typography.Text type="secondary" style={{ display: 'block', fontSize: 12 }}>
          {tk(`help.${hintKey}`)}
        </Typography.Text>
      )}
    </div>
  );

  return (
    <Card
      title={tk('title')}
      extra={
        <Space>
          <Button icon={<SafetyCertificateOutlined aria-hidden />} onClick={openExport}>
            {tk('ssl.export')}
          </Button>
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
                    {profile.spec.role === 'entry' &&
                      sslStatusText(tk, profile.spec.certExpiry, profile.spec.certIssuer) && (
                        <Typography.Text type="secondary">
                          {profile.spec.sslDomain ? `${profile.spec.sslDomain} · ` : ''}
                          {sslStatusText(tk, profile.spec.certExpiry, profile.spec.certIssuer)}
                        </Typography.Text>
                      )}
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
                      {profile.spec.role === 'entry' &&
                        (profile.spec.certExpiry ||
                          profile.spec.sslMethod === 'arvan' ||
                          profile.spec.sslMethod === 'manual') && (
                          <Button
                            size="small"
                            icon={<SafetyCertificateOutlined aria-hidden />}
                            loading={busy === `${profile.id}-ssl-renew`}
                            onClick={() => onCardRenew(profile)}
                          >
                            {tk('ssl.renew')}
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
        onCancel={() => {
          clearSslSecrets();
          setFormOpen(false);
        }}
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
            <Col span={12}>{textField('name', 'name', 'vless-rev', 'name')}</Col>
            <Col span={12}>
              {helpLabel('role', 'role')}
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
            <Col span={12}>
              {textField(
                'entryHost',
                'entryHost',
                'user.yourdomain.com',
                'entryHost',
                'hintEntryHost',
              )}
            </Col>
            <Col span={12}>
              {helpLabel('transport', 'transport')}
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
              {helpLabel('reversePort', 'reversePort')}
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
              {helpLabel('userPort', 'userPort')}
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
            <Col span={12}>
              {textField(
                'userAddress',
                'userAddress',
                'snapp.ir',
                'userAddress',
                'hintUserAddress',
              )}
            </Col>
            <Col span={12}>
              {textField('userSni', 'userSni', 'user.yourdomain.com', 'userSni', 'hintUserSni')}
            </Col>
          </Row>
          <Row gutter={12}>
            <Col span={12}>
              {textField('reverseAddress', 'reverseAddress', 'snapp.ir', 'reverseAddress')}
            </Col>
            <Col span={12}>
              {textField('reverseSni', 'reverseSni', 'rev.yourdomain.com', 'reverseSni')}
            </Col>
          </Row>
          <Row gutter={12}>
            <Col span={12}>
              {textField('userHost', 'userHost', 'user.yourdomain.com', 'userHost')}
            </Col>
            <Col span={12}>{textField('path', 'path', '/live', 'path')}</Col>
          </Row>
          <Row gutter={12}>
            <Col span={12}>
              {textField('reverseTag', 'reverseTag', 'vlessrev-vless-rev', 'reverseTag')}
            </Col>
          </Row>
          {spec.role === 'entry' && (
            <Card size="small" title={tk('ssl.title')}>
              <Space direction="vertical" style={{ width: '100%' }} size="middle">
                <Row gutter={12}>
                  <Col span={12}>
                    {textField('ssl.domain', 'sslDomain', 'yourdomain.com', 'sslDomain')}
                  </Col>
                  <Col span={12}>
                    {helpLabel('ssl.method', 'sslMethod')}
                    <Select
                      style={{ width: '100%' }}
                      aria-label={tk('ssl.method')}
                      value={spec.sslMethod ?? 'existing'}
                      options={[
                        { value: 'existing', label: tk('ssl.methodExisting') },
                        { value: 'arvan', label: tk('ssl.methodArvan') },
                        { value: 'manual', label: tk('ssl.methodManual') },
                        { value: 'import', label: tk('ssl.methodImport') },
                        { value: 'paste', label: tk('ssl.methodPaste') },
                      ]}
                      onChange={(v: VlessReverseSslMethod) => patch({ sslMethod: v })}
                    />
                  </Col>
                </Row>
                {spec.sslMethod === 'existing' && (
                  <Typography.Text type="secondary">{tk('ssl.existingHint')}</Typography.Text>
                )}
                {(spec.sslMethod === 'arvan' || spec.sslMethod === 'manual') && (
                  <>
                    <Row gutter={12}>
                      <Col span={12}>
                        {textField('ssl.email', 'sslEmail', 'admin@yourdomain.com', 'sslEmail')}
                      </Col>
                      <Col span={12}>
                        {helpLabel('ssl.wildcard', 'sslWildcard')}
                        <div>
                          <Switch
                            aria-label={tk('ssl.wildcard')}
                            checked={sslWildcard}
                            onChange={setSslWildcard}
                          />
                        </div>
                      </Col>
                    </Row>
                    {spec.sslMethod === 'arvan' && (
                      <Row gutter={12}>
                        <Col span={12}>
                          {helpLabel('ssl.arvanToken', 'arvanToken')}
                          <Input.Password
                            aria-label={tk('ssl.arvanToken')}
                            autoComplete="off"
                            value={arvanToken}
                            onChange={(e) => setArvanToken(e.target.value)}
                          />
                        </Col>
                        <Col span={12}>
                          {helpLabel('ssl.zone', 'arvanZone')}
                          <Input
                            aria-label={tk('ssl.zone')}
                            value={sslZone}
                            placeholder="yourdomain.com"
                            onChange={(e) => setSslZone(e.target.value)}
                          />
                        </Col>
                      </Row>
                    )}
                    <Typography.Text type="secondary">
                      {spec.sslMethod === 'arvan' ? tk('ssl.arvanTokenHint') + ' ' : ''}
                      {tk('ssl.autoRenewHint')}
                    </Typography.Text>
                    <Space wrap>
                      <Button
                        icon={<SafetyCertificateOutlined aria-hidden />}
                        loading={sslBusy === 'issue'}
                        onClick={onSslIssue}
                      >
                        {tk('ssl.issue')}
                      </Button>
                      {txtRecords.length > 0 && (
                        <Space size={2}>
                          <Button
                            type="primary"
                            loading={sslBusy === 'verify'}
                            onClick={onSslVerify}
                          >
                            {tk('ssl.verify')}
                          </Button>
                          {helpIcon('ssl.verify', 'txtVerify')}
                        </Space>
                      )}
                    </Space>
                  </>
                )}
                {txtRecords.length > 0 && (
                  <Space direction="vertical" style={{ width: '100%' }}>
                    <Alert
                      type="warning"
                      showIcon
                      message={tk('ssl.txtTitle')}
                      description={tk('ssl.txtHint')}
                    />
                    {txtRecords.map((record) => (
                      <Space
                        key={`${record.name}-${record.value}`}
                        direction="vertical"
                        style={{ width: '100%' }}
                      >
                        {helpLabel('ssl.txtName', 'txtName')}
                        <Space.Compact style={{ width: '100%' }}>
                          <Input aria-label={tk('ssl.txtName')} readOnly value={record.name} />
                          <Button
                            icon={<CopyOutlined aria-hidden />}
                            onClick={() => copy(record.name)}
                          >
                            {tk('copy')}
                          </Button>
                        </Space.Compact>
                        {helpLabel('ssl.txtValue', 'txtValue')}
                        <Space.Compact style={{ width: '100%' }}>
                          <Input aria-label={tk('ssl.txtValue')} readOnly value={record.value} />
                          <Button
                            icon={<CopyOutlined aria-hidden />}
                            onClick={() => copy(record.value)}
                          >
                            {tk('copy')}
                          </Button>
                        </Space.Compact>
                      </Space>
                    ))}
                    {spec.sslMethod !== 'arvan' && spec.sslMethod !== 'manual' && (
                      <Space size={2}>
                        <Button type="primary" loading={sslBusy === 'verify'} onClick={onSslVerify}>
                          {tk('ssl.verify')}
                        </Button>
                        {helpIcon('ssl.verify', 'txtVerify')}
                      </Space>
                    )}
                  </Space>
                )}
                {spec.sslMethod === 'import' && (
                  <>
                    <Typography.Text type="secondary">{tk('ssl.importHint')}</Typography.Text>
                    {helpLabel('ssl.transferCode', 'transferCode')}
                    <Input.TextArea
                      aria-label={tk('ssl.transferCode')}
                      rows={4}
                      value={transferCode}
                      onChange={(e) => setTransferCode(e.target.value)}
                    />
                    {helpLabel('ssl.transferPassword', 'transferPassword')}
                    <Input.Password
                      aria-label={tk('ssl.transferPassword')}
                      autoComplete="off"
                      value={transferPassword}
                      onChange={(e) => setTransferPassword(e.target.value)}
                    />
                    <Button
                      icon={<ImportOutlined aria-hidden />}
                      loading={sslBusy === 'import'}
                      onClick={onSslImport}
                    >
                      {tk('ssl.import')}
                    </Button>
                  </>
                )}
                {spec.sslMethod === 'paste' && (
                  <>
                    <Typography.Text type="secondary">{tk('ssl.pasteHint')}</Typography.Text>
                    {helpLabel('ssl.certPem', 'certPem')}
                    <Input.TextArea
                      aria-label={tk('ssl.certPem')}
                      rows={4}
                      value={certPem}
                      onChange={(e) => setCertPem(e.target.value)}
                    />
                    {helpLabel('ssl.keyPem', 'keyPem')}
                    <Input.TextArea
                      aria-label={tk('ssl.keyPem')}
                      rows={4}
                      value={keyPem}
                      onChange={(e) => setKeyPem(e.target.value)}
                    />
                    <Button
                      icon={<ImportOutlined aria-hidden />}
                      loading={sslBusy === 'import'}
                      onClick={onSslImport}
                    >
                      {tk('ssl.import')}
                    </Button>
                  </>
                )}
                <Row gutter={12}>
                  <Col span={12}>
                    {textField(
                      'certFile',
                      'certFile',
                      '/etc/x-ui/vlessreverse-certs/vless-rev/fullchain.pem',
                      'certFile',
                    )}
                  </Col>
                  <Col span={12}>
                    {textField(
                      'keyFile',
                      'keyFile',
                      '/etc/x-ui/vlessreverse-certs/vless-rev/privkey.pem',
                      'keyFile',
                    )}
                  </Col>
                </Row>
                {sslStatusText(tk, spec.certExpiry, spec.certIssuer) && (
                  <Space wrap>
                    <Typography.Text type="secondary">
                      {sslStatusText(tk, spec.certExpiry, spec.certIssuer)}
                    </Typography.Text>
                    {editing && (
                      <Button
                        size="small"
                        icon={<ReloadOutlined aria-hidden />}
                        loading={sslBusy === 'renew'}
                        onClick={onSslRenew}
                      >
                        {tk('ssl.renew')}
                      </Button>
                    )}
                  </Space>
                )}
              </Space>
            </Card>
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
          <div>
            {helpLabel('name', 'importName')}
            <Input
              aria-label={tk('name')}
              value={importName}
              placeholder="vless-rev"
              onChange={(e) => setImportName(e.target.value)}
            />
          </div>
          <div>
            {helpLabel('pairingTitle', 'importCode')}
            <Input.TextArea
              aria-label={tk('pairingTitle')}
              rows={5}
              value={importCode}
              onChange={(e) => setImportCode(e.target.value)}
            />
          </div>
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
          <div>
            {helpLabel('pairingTitle', 'pairingCode')}
            <Input.TextArea aria-label={tk('pairingTitle')} rows={5} readOnly value={pairingCode} />
          </div>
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
        <div>
          {helpLabel('clientLink', 'clientLink')}
          <Input.TextArea aria-label={tk('clientLink')} rows={4} readOnly value={clientLink} />
        </div>
      </Modal>

      <Modal
        open={exportOpen}
        title={tk('ssl.exportTitle')}
        onCancel={closeExport}
        footer={
          exportCode
            ? [
                <Button
                  key="copy"
                  icon={<CopyOutlined aria-hidden />}
                  onClick={() => copy(exportCode)}
                >
                  {tk('copy')}
                </Button>,
                <Button key="close" onClick={closeExport}>
                  {tk('close')}
                </Button>,
              ]
            : [
                <Button key="cancel" onClick={closeExport}>
                  {tk('close')}
                </Button>,
                <Button
                  key="export"
                  type="primary"
                  icon={<SafetyCertificateOutlined aria-hidden />}
                  loading={sslBusy === 'export'}
                  onClick={onExport}
                >
                  {tk('ssl.export')}
                </Button>,
              ]
        }
      >
        <Space direction="vertical" style={{ width: '100%' }} size="middle">
          <Alert type="info" showIcon message={tk('ssl.exportHint')} />
          {exportCode ? (
            <>
              <Alert type="warning" showIcon message={tk('ssl.exportWarning')} />
              {helpLabel('ssl.exportCode', 'exportCode')}
              <Input.TextArea
                aria-label={tk('ssl.exportCode')}
                rows={5}
                readOnly
                value={exportCode}
              />
              {exportExpiresAt > 0 && (
                <Typography.Text type="secondary">
                  {tk('ssl.exportExpires').replace(
                    '{date}',
                    new Date(exportExpiresAt * 1000).toLocaleString(),
                  )}
                </Typography.Text>
              )}
            </>
          ) : (
            <>
              <div>
                {helpLabel('ssl.domain', 'exportDomain')}
                <Input
                  aria-label={tk('ssl.domain')}
                  value={exportDomain}
                  placeholder="yourdomain.com"
                  onChange={(e) => setExportDomain(e.target.value)}
                />
              </div>
              <div>
                {helpLabel('certFile', 'exportCertFile')}
                <Input
                  aria-label={tk('certFile')}
                  value={exportCertFile}
                  placeholder="/etc/x-ui/vlessreverse-certs/vless-rev/fullchain.pem"
                  onChange={(e) => setExportCertFile(e.target.value)}
                />
              </div>
              <div>
                {helpLabel('keyFile', 'exportKeyFile')}
                <Input
                  aria-label={tk('keyFile')}
                  value={exportKeyFile}
                  placeholder="/etc/x-ui/vlessreverse-certs/vless-rev/privkey.pem"
                  onChange={(e) => setExportKeyFile(e.target.value)}
                />
              </div>
              <div>
                {helpLabel('ssl.exportPassword', 'exportPassword')}
                <Input.Password
                  aria-label={tk('ssl.exportPassword')}
                  autoComplete="off"
                  value={exportPassword}
                  onChange={(e) => setExportPassword(e.target.value)}
                />
              </div>
            </>
          )}
        </Space>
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
