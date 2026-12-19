import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import {
  Alert,
  Button,
  Card,
  Divider,
  Input,
  InputNumber,
  Modal,
  Radio,
  Select,
  Space,
  Switch,
  Typography,
} from 'antd';
import {
  ArrowDownOutlined,
  ArrowUpOutlined,
  DeleteOutlined,
  PlusOutlined,
  StarOutlined,
} from '@ant-design/icons';

import {
  TUNNEL_TRANSPORTS,
  type Carrier,
  type Forward,
  type TunnelSpec,
} from '@/schemas/api/tunnel';

const RAW = new Set(['fec-raw', 'raw-tun', 'mirage']);
const HTTP_LIKE = new Set(['ws', 'wss', 'http', 'https', 'xhttp', 'xhttps']);

export function defaultSpec(): TunnelSpec {
  return {
    name: 'tunnel-1',
    role: 'iran',
    direction: 'reverse',
    carry: 'ports',
    carriers: [{ transport: 'xhttps', port: 8443, enabled: true }],
    forwards: [{ listen: 443, target: '127.0.0.1:8443', protocol: 'tcp' }],
    failover: { enabled: false, returnAfterSec: 300, downAfterSec: 10, spread: false },
    tun: { name: 'ez0', address: '10.99.0.1', peerAddress: '10.99.0.2', mtu: 1400 },
  };
}

interface Props {
  open: boolean;
  initial: TunnelSpec | null;
  initialKey: string;
  saving: boolean;
  onCancel: () => void;
  onSave: (spec: TunnelSpec, key: string) => void;
}

export default function TunnelFormModal({
  open,
  initial,
  initialKey,
  saving,
  onCancel,
  onSave,
}: Props) {
  const { t } = useTranslation();
  // Parent remounts via key on every open, so initial state is fresh.
  const [spec, setSpec] = useState<TunnelSpec>(() =>
    initial ? structuredClone(initial) : defaultSpec(),
  );
  const [key, setKey] = useState(initialKey);

  const dials = spec.direction === 'direct' ? spec.role === 'iran' : spec.role !== 'iran';
  const set = (patch: Partial<TunnelSpec>) => setSpec((s) => ({ ...s, ...patch }));
  const setCarrier = (i: number, patch: Partial<Carrier>) =>
    setSpec((s) => ({
      ...s,
      carriers: s.carriers.map((c, j) => (j === i ? { ...c, ...patch } : c)),
    }));
  const moveCarrier = (i: number, dir: -1 | 1) =>
    setSpec((s) => {
      const carriers = [...s.carriers];
      const j = i + dir;
      if (j < 0 || j >= carriers.length) return s;
      [carriers[i], carriers[j]] = [carriers[j], carriers[i]];
      return { ...s, carriers };
    });
  const makeMain = (i: number) =>
    setSpec((s) => {
      const carriers = [...s.carriers];
      const [picked] = carriers.splice(i, 1);
      carriers.unshift(picked);
      return { ...s, carriers };
    });
  const setForward = (i: number, patch: Partial<Forward>) =>
    setSpec((s) => ({
      ...s,
      forwards: (s.forwards ?? []).map((f, j) => (j === i ? { ...f, ...patch } : f)),
    }));

  const label = (text: string) => (
    <Typography.Text type="secondary" style={{ display: 'block', marginBottom: 4 }}>
      {text}
    </Typography.Text>
  );

  return (
    <Modal
      open={open}
      title={t('pages.tunnels.formTitle')}
      width={860}
      confirmLoading={saving}
      okText={t('save')}
      cancelText={t('cancel')}
      onCancel={onCancel}
      onOk={() => onSave(spec, key)}
      destroyOnHidden
    >
      <Space direction="vertical" size="middle" style={{ width: '100%' }}>
        <Space wrap size="large">
          <div>
            {label(t('pages.tunnels.name'))}
            <Input
              aria-label={t('pages.tunnels.name')}
              value={spec.name}
              onChange={(e) => set({ name: e.target.value })}
              style={{ width: 200 }}
            />
          </div>
          <div>
            {label(t('pages.tunnels.role'))}
            <Radio.Group
              aria-label={t('pages.tunnels.role')}
              value={spec.role}
              onChange={(e) => set({ role: e.target.value })}
            >
              <Radio.Button value="iran">{t('pages.tunnels.roleIran')}</Radio.Button>
              <Radio.Button value="foreign">{t('pages.tunnels.roleForeign')}</Radio.Button>
            </Radio.Group>
          </div>
          <div>
            {label(t('pages.tunnels.direction'))}
            <Radio.Group
              aria-label={t('pages.tunnels.direction')}
              value={spec.direction}
              onChange={(e) => set({ direction: e.target.value })}
            >
              <Radio.Button value="reverse">{t('pages.tunnels.directionReverse')}</Radio.Button>
              <Radio.Button value="direct">{t('pages.tunnels.directionDirect')}</Radio.Button>
            </Radio.Group>
          </div>
          <div>
            {label(t('pages.tunnels.carry'))}
            <Select
              aria-label={t('pages.tunnels.carry')}
              value={spec.carry}
              style={{ width: 170 }}
              onChange={(carry) => set({ carry })}
              options={[
                { value: 'ports', label: t('pages.tunnels.carryPorts') },
                { value: 'socks', label: 'SOCKS5' },
                { value: 'tun', label: 'TUN' },
                { value: 'tunports', label: 'TUN + ports' },
              ]}
            />
          </div>
        </Space>

        <div>
          {label(t('pages.tunnels.publicAddress'))}
          <Input
            aria-label={t('pages.tunnels.publicAddress')}
            value={spec.publicAddress ?? ''}
            placeholder="entry.example.com"
            onChange={(e) => set({ publicAddress: e.target.value })}
          />
        </div>

        <Divider>{t('pages.tunnels.carriers')}</Divider>
        {spec.carriers.map((carrier, i) => (
          <Card
            key={i}
            size="small"
            title={`${i + 1}. ${carrier.transport.toUpperCase()}${i === 0 ? ` — ${t('pages.tunnels.main')}` : ''}`}
            extra={
              <Space>
                <Switch
                  aria-label={t('pages.tunnels.name')}
                  checked={carrier.enabled}
                  onChange={(enabled) => setCarrier(i, { enabled })}
                  checkedChildren={t('pages.tunnels.on')}
                  unCheckedChildren={t('pages.tunnels.off')}
                />
                <Button
                  size="small"
                  icon={<StarOutlined aria-hidden />}
                  disabled={i === 0}
                  onClick={() => makeMain(i)}
                >
                  {t('pages.tunnels.makeMain')}
                </Button>
                <Button
                  size="small"
                  icon={<ArrowUpOutlined aria-hidden />}
                  disabled={i === 0}
                  onClick={() => moveCarrier(i, -1)}
                />
                <Button
                  size="small"
                  icon={<ArrowDownOutlined aria-hidden />}
                  disabled={i === spec.carriers.length - 1}
                  onClick={() => moveCarrier(i, 1)}
                />
                <Button
                  size="small"
                  danger
                  icon={<DeleteOutlined aria-hidden />}
                  disabled={spec.carriers.length === 1}
                  onClick={() => set({ carriers: spec.carriers.filter((_, j) => j !== i) })}
                />
              </Space>
            }
          >
            <Space direction="vertical" style={{ width: '100%' }}>
              {RAW.has(carrier.transport) && (
                <Alert
                  type="warning"
                  showIcon
                  message={
                    carrier.transport === 'mirage'
                      ? t('pages.tunnels.mirageWarning')
                      : t('pages.tunnels.rawWarning')
                  }
                />
              )}
              {carrier.transport === 'game' && (
                <Alert type="info" showIcon message={t('pages.tunnels.gameWarning')} />
              )}
              {carrier.transport === 'fec-udp' && (
                <Alert
                  type="info"
                  showIcon
                  message={`FEC-UDP also needs its knock port open (UDP ${
                    carrier.port + 10000 <= 65535 ? carrier.port + 10000 : carrier.port - 1000
                  }) on the listening server, or this carrier stays Down.`}
                />
              )}
              <Space wrap size="middle">
                <div>
                  {label(t('pages.tunnels.transport'))}
                  <Select
                    aria-label={t('pages.tunnels.transport')}
                    value={carrier.transport}
                    style={{ width: 150 }}
                    onChange={(transport) => setCarrier(i, { transport })}
                    options={TUNNEL_TRANSPORTS.map((value) => ({
                      value,
                      label: value.toUpperCase(),
                    }))}
                  />
                </div>
                <div>
                  {label(t('pages.tunnels.port'))}
                  <InputNumber
                    aria-label={t('pages.tunnels.port')}
                    value={carrier.port}
                    min={1}
                    max={65535}
                    onChange={(port) => setCarrier(i, { port: port ?? 8443 })}
                  />
                </div>
                {dials && !RAW.has(carrier.transport) && (
                  <div>
                    {label(t('pages.tunnels.peerHost'))}
                    <Input
                      aria-label={t('pages.tunnels.peerHost')}
                      value={carrier.peerHost ?? ''}
                      placeholder="exit.example.com"
                      style={{ width: 220 }}
                      onChange={(e) => setCarrier(i, { peerHost: e.target.value })}
                    />
                  </div>
                )}
                {HTTP_LIKE.has(carrier.transport) && (
                  <div>
                    {label(t('pages.tunnels.cdnHost'))}
                    <Input
                      aria-label={t('pages.tunnels.cdnHost')}
                      value={carrier.cdnHost ?? ''}
                      placeholder="cdn.example.com"
                      style={{ width: 220 }}
                      onChange={(e) => setCarrier(i, { cdnHost: e.target.value })}
                    />
                  </div>
                )}
                {HTTP_LIKE.has(carrier.transport) && (
                  <div>
                    {label(t('pages.tunnels.httpPath'))}
                    <Input
                      aria-label={t('pages.tunnels.httpPath')}
                      value={carrier.httpPath ?? ''}
                      placeholder="/tunnel"
                      style={{ width: 140 }}
                      onChange={(e) => setCarrier(i, { httpPath: e.target.value })}
                    />
                  </div>
                )}
                {(carrier.transport === 'xhttp' || carrier.transport === 'xhttps') && (
                  <div>
                    {label('XHTTP mode')}
                    <Select
                      aria-label={t('pages.tunnels.name')}
                      value={carrier.xhttpMode || 'stream-up'}
                      style={{ width: 140 }}
                      onChange={(xhttpMode) => setCarrier(i, { xhttpMode })}
                      options={['stream-up', 'packet-up', 'auto'].map((value) => ({
                        value,
                        label: value,
                      }))}
                    />
                  </div>
                )}
                {carrier.transport === 'parallax' && (
                  <div>
                    {label('Parallax mode')}
                    <Select
                      aria-label={t('pages.tunnels.name')}
                      value={carrier.parallaxMode || 'stream'}
                      style={{ width: 130 }}
                      onChange={(parallaxMode) => setCarrier(i, { parallaxMode })}
                      options={['stream', 'packet'].map((value) => ({ value, label: value }))}
                    />
                  </div>
                )}
                {dials && ['wss', 'https', 'xhttps'].includes(carrier.transport) && (
                  <div>
                    {label('SNI')}
                    <Input
                      aria-label={t('pages.tunnels.name')}
                      value={carrier.sni ?? ''}
                      style={{ width: 200 }}
                      onChange={(e) => setCarrier(i, { sni: e.target.value })}
                    />
                  </div>
                )}
                {RAW.has(carrier.transport) && (
                  <>
                    <div>
                      {label(t('pages.tunnels.rawProfile'))}
                      <Select
                        aria-label={t('pages.tunnels.rawProfile')}
                        value={carrier.rawProfile || 'tcp'}
                        style={{ width: 120 }}
                        onChange={(rawProfile) => setCarrier(i, { rawProfile })}
                        options={['tcp', 'udp', 'icmp', 'gre', 'ipip', 'raw', 'dns'].map(
                          (value) => ({
                            value,
                            label: value.toUpperCase(),
                          }),
                        )}
                      />
                    </div>
                    <div>
                      {label(t('pages.tunnels.rawPeerIp'))}
                      <Input
                        aria-label={t('pages.tunnels.rawPeerIp')}
                        value={carrier.rawPeerIp ?? ''}
                        placeholder="198.51.100.20"
                        style={{ width: 170 }}
                        onChange={(e) => setCarrier(i, { rawPeerIp: e.target.value })}
                      />
                    </div>
                  </>
                )}
                {carrier.transport === 'mirage' && (
                  <>
                    <div>
                      {label(t('pages.tunnels.spoofSrcIp'))}
                      <Input
                        aria-label={t('pages.tunnels.spoofSrcIp')}
                        value={carrier.spoofSrcIp ?? ''}
                        placeholder="203.0.113.99"
                        style={{ width: 170 }}
                        onChange={(e) => setCarrier(i, { spoofSrcIp: e.target.value })}
                      />
                    </div>
                    <div>
                      {label(t('pages.tunnels.spoofDstIp'))}
                      <Input
                        aria-label={t('pages.tunnels.spoofDstIp')}
                        value={carrier.spoofDstIp ?? ''}
                        style={{ width: 170 }}
                        onChange={(e) => setCarrier(i, { spoofDstIp: e.target.value })}
                      />
                    </div>
                  </>
                )}
                {(carrier.transport === 'game' || carrier.gameMode) && (
                  <>
                    <div>
                      {label(t('pages.tunnels.gamePort'))}
                      <InputNumber
                        aria-label={t('pages.tunnels.gamePort')}
                        value={carrier.gamePort}
                        min={1}
                        max={65535}
                        onChange={(gamePort) => setCarrier(i, { gamePort: gamePort ?? undefined })}
                      />
                    </div>
                    <div>
                      {label(t('pages.tunnels.gameCopies'))}
                      <InputNumber
                        aria-label={t('pages.tunnels.gameCopies')}
                        value={carrier.gameCopies ?? 3}
                        min={1}
                        max={16}
                        onChange={(gameCopies) => setCarrier(i, { gameCopies: gameCopies ?? 3 })}
                      />
                    </div>
                    {spec.role === 'foreign' && (
                      <div>
                        {label(t('pages.tunnels.gamePeerIp'))}
                        <Input
                          aria-label={t('pages.tunnels.gamePeerIp')}
                          value={carrier.gamePeerIp ?? ''}
                          placeholder="203.0.113.10"
                          style={{ width: 170 }}
                          onChange={(e) => setCarrier(i, { gamePeerIp: e.target.value })}
                        />
                      </div>
                    )}
                  </>
                )}
                <div>
                  {label(t('pages.tunnels.ipv6'))}
                  <Switch
                    aria-label={t('pages.tunnels.ipv6')}
                    checked={!!carrier.ipv6}
                    onChange={(ipv6) => setCarrier(i, { ipv6 })}
                  />
                </div>
                {(carrier.transport === 'fec-udp' || carrier.transport === 'kcp') && (
                  <>
                    <div>
                      {label(t('pages.tunnels.hopFirst'))}
                      <InputNumber
                        aria-label={t('pages.tunnels.hopFirst')}
                        value={carrier.hopFirst}
                        min={0}
                        max={65535}
                        onChange={(hopFirst) => setCarrier(i, { hopFirst: hopFirst ?? undefined })}
                      />
                    </div>
                    <div>
                      {label(t('pages.tunnels.hopLast'))}
                      <InputNumber
                        aria-label={t('pages.tunnels.hopLast')}
                        value={carrier.hopLast}
                        min={0}
                        max={65535}
                        onChange={(hopLast) => setCarrier(i, { hopLast: hopLast ?? undefined })}
                      />
                    </div>
                  </>
                )}
              </Space>
            </Space>
          </Card>
        ))}
        <Button
          icon={<PlusOutlined aria-hidden />}
          disabled={spec.carriers.length >= 8}
          onClick={() =>
            set({
              carriers: [
                ...spec.carriers,
                { transport: 'tcp', port: 9000 + spec.carriers.length, enabled: true },
              ],
              failover: { ...(spec.failover ?? { enabled: false }), enabled: true },
            })
          }
        >
          {t('pages.tunnels.addCarrier')}
        </Button>

        {spec.carriers.length > 1 && (
          <Space wrap size="large">
            <div>
              {label(t('pages.tunnels.failover'))}
              <Switch
                aria-label={t('pages.tunnels.failover')}
                checked={!!spec.failover?.enabled}
                onChange={(enabled) =>
                  set({ failover: { ...(spec.failover ?? { enabled: false }), enabled } })
                }
              />
            </div>
            <div>
              {label(t('pages.tunnels.spread'))}
              <Switch
                aria-label={t('pages.tunnels.spread')}
                checked={!!spec.failover?.spread}
                onChange={(spread) =>
                  set({ failover: { ...(spec.failover ?? { enabled: true }), spread } })
                }
              />
            </div>
            <div>
              {label(t('pages.tunnels.returnAfter'))}
              <InputNumber
                aria-label={t('pages.tunnels.returnAfter')}
                value={spec.failover?.returnAfterSec ?? 300}
                min={30}
                max={86400}
                onChange={(returnAfterSec) =>
                  set({
                    failover: {
                      ...(spec.failover ?? { enabled: true }),
                      returnAfterSec: returnAfterSec ?? 300,
                    },
                  })
                }
              />
            </div>
            <div>
              {label(t('pages.tunnels.downAfter'))}
              <InputNumber
                aria-label={t('pages.tunnels.downAfter')}
                value={spec.failover?.downAfterSec ?? 10}
                min={5}
                max={3600}
                onChange={(downAfterSec) =>
                  set({
                    failover: {
                      ...(spec.failover ?? { enabled: true }),
                      downAfterSec: downAfterSec ?? 10,
                    },
                  })
                }
              />
            </div>
          </Space>
        )}

        {(spec.carry === 'ports' || spec.carry === 'tunports') && spec.role === 'iran' && (
          <>
            <Divider>{t('pages.tunnels.forwards')}</Divider>
            {(spec.forwards ?? []).map((forward, i) => (
              <Space key={i} wrap>
                <InputNumber
                  aria-label={t('pages.tunnels.listen')}
                  value={forward.listen}
                  min={1}
                  max={65535}
                  addonBefore={t('pages.tunnels.listen')}
                  onChange={(listen) => setForward(i, { listen: listen ?? 443 })}
                />
                <Input
                  aria-label={t('pages.tunnels.target')}
                  value={forward.target}
                  placeholder="127.0.0.1:8443"
                  addonBefore={t('pages.tunnels.target')}
                  style={{ width: 260 }}
                  onChange={(e) => setForward(i, { target: e.target.value })}
                />
                <Select
                  aria-label={t('pages.tunnels.name')}
                  value={forward.protocol || 'tcp'}
                  style={{ width: 110 }}
                  onChange={(protocol) => setForward(i, { protocol })}
                  options={['tcp', 'udp', 'both'].map((value) => ({
                    value,
                    label: value.toUpperCase(),
                  }))}
                />
                <Button
                  danger
                  icon={<DeleteOutlined aria-hidden />}
                  onClick={() => set({ forwards: (spec.forwards ?? []).filter((_, j) => j !== i) })}
                />
              </Space>
            ))}
            <Button
              icon={<PlusOutlined aria-hidden />}
              onClick={() =>
                set({
                  forwards: [
                    ...(spec.forwards ?? []),
                    { listen: 443, target: '127.0.0.1:443', protocol: 'tcp' },
                  ],
                })
              }
            >
              {t('pages.tunnels.addForward')}
            </Button>
          </>
        )}

        {spec.carry === 'socks' && spec.role === 'iran' && (
          <div>
            {label(t('pages.tunnels.socksBind'))}
            <Input
              aria-label={t('pages.tunnels.socksBind')}
              value={spec.socksBind ?? '127.0.0.1:1080'}
              style={{ width: 220 }}
              onChange={(e) => set({ socksBind: e.target.value })}
            />
            <Alert
              type="warning"
              showIcon
              style={{ marginTop: 8 }}
              message={t('pages.tunnels.socksWarning')}
            />
          </div>
        )}

        {spec.role === 'foreign' && spec.carry !== 'tun' && (
          <div>
            {label(t('pages.tunnels.allowedTargets'))}
            <Input
              aria-label={t('pages.tunnels.allowedTargets')}
              value={(spec.allowedTargets ?? []).join(', ')}
              placeholder="127.0.0.1:*"
              onChange={(e) =>
                set({
                  allowedTargets: e.target.value
                    .split(',')
                    .map((v) => v.trim())
                    .filter(Boolean),
                })
              }
            />
          </div>
        )}

        {(spec.carry === 'tun' ||
          spec.carry === 'tunports' ||
          spec.carriers[0]?.transport === 'raw-tun') && (
          <Space wrap size="middle">
            <div>
              {label(t('pages.tunnels.tunAddress'))}
              <Input
                aria-label={t('pages.tunnels.tunAddress')}
                value={spec.tun?.address ?? ''}
                style={{ width: 150 }}
                onChange={(e) => set({ tun: { ...(spec.tun ?? {}), address: e.target.value } })}
              />
            </div>
            <div>
              {label(t('pages.tunnels.tunPeer'))}
              <Input
                aria-label={t('pages.tunnels.tunPeer')}
                value={spec.tun?.peerAddress ?? ''}
                style={{ width: 150 }}
                onChange={(e) => set({ tun: { ...(spec.tun ?? {}), peerAddress: e.target.value } })}
              />
            </div>
            <div>
              {label('MTU')}
              <InputNumber
                aria-label={t('pages.tunnels.tunPeer')}
                value={spec.tun?.mtu ?? 1400}
                min={576}
                max={9000}
                onChange={(mtu) => set({ tun: { ...(spec.tun ?? {}), mtu: mtu ?? 1400 } })}
              />
            </div>
            {spec.carry === 'tunports' && (
              <div>
                {label(t('pages.tunnels.tunForwardingPort'))}
                <InputNumber
                  aria-label={t('pages.tunnels.tunForwardingPort')}
                  value={spec.tun?.forwardingPort}
                  min={1}
                  max={65535}
                  onChange={(forwardingPort) =>
                    set({
                      tun: { ...(spec.tun ?? {}), forwardingPort: forwardingPort ?? undefined },
                    })
                  }
                />
              </div>
            )}
          </Space>
        )}

        <Divider>{t('pages.tunnels.key')}</Divider>
        <Input.Password
          aria-label={t('pages.tunnels.keyPlaceholder')}
          value={key}
          placeholder={t('pages.tunnels.keyPlaceholder')}
          onChange={(e) => setKey(e.target.value)}
        />
        <Typography.Text type="secondary">{t('pages.tunnels.keyHint')}</Typography.Text>
      </Space>
    </Modal>
  );
}
