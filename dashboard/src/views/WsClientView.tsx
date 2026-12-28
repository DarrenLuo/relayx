import { useEffect, useRef, useState } from 'react';
import mqtt, { type IClientOptions, type MqttClient } from 'mqtt';
import { Shuffle } from 'lucide-react';
import { useI18n } from '../lib/i18n';
import { useToast } from '../components/Toast';
import { Field, Panel, SectionHead, StatusTag, ToggleSwitch } from '../components/UiPrimitives';
import { WsMessageStream, type WsPacketLog } from './ws/WsMessageStream';
import { WsPublishPanel } from './ws/WsPublishPanel';

type ConnState = 'disconnected' | 'connecting' | 'connected' | 'reconnecting';

interface ActiveSub {
  topic: string;
  qos: 0 | 1 | 2;
  count: number;
}

const randomClientId = () => `relayx-ws-${Math.random().toString(36).slice(2, 8)}`;

function defaultWsUrl(): string {
  const proto = window.location.protocol === 'https:' ? 'wss' : 'ws';
  const host = window.location.hostname || '127.0.0.1';
  return `${proto}://${host}:${proto === 'wss' ? 8084 : 8083}/mqtt`;
}

function mqttMatches(filter: string, topic: string): boolean {
  if (topic.startsWith('$') && (filter.startsWith('+') || filter.startsWith('#'))) return false;
  if (filter === '#' || filter === topic) return true;
  const fParts = filter.split('/');
  const tParts = topic.split('/');
  for (let i = 0; i < fParts.length; i += 1) {
    if (fParts[i] === '#') return true;
    if (i >= tParts.length) return false;
    if (fParts[i] !== '+' && fParts[i] !== tParts[i]) return false;
  }
  return fParts.length === tParts.length;
}

function nowStamp(): string {
  const d = new Date();
  return `${d.toLocaleTimeString([], { hour12: false })}.${String(d.getMilliseconds()).padStart(3, '0')}`;
}

export function WsClientView() {
  const { t } = useI18n();
  const notify = useToast();
  const clientRef = useRef<MqttClient | null>(null);
  const nextLogId = useRef(1);

  const [url, setUrl] = useState(defaultWsUrl);
  const [clientId, setClientId] = useState(randomClientId);
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [protoVer, setProtoVer] = useState<'5' | '4'>('5');
  const [keepalive, setKeepalive] = useState('60');
  const [cleanStart, setCleanStart] = useState(true);
  const [connState, setConnState] = useState<ConnState>('disconnected');
  const [connError, setConnError] = useState<string | null>(null);

  const [subTopic, setSubTopic] = useState('sensors/#');
  const [subQos, setSubQos] = useState<'0' | '1' | '2'>('1');
  const [subs, setSubs] = useState<ActiveSub[]>([]);
  const [messages, setMessages] = useState<WsPacketLog[]>([]);

  useEffect(() => {
    return () => {
      clientRef.current?.end(true);
      clientRef.current = null;
    };
  }, []);

  const appendLog = (entry: Omit<WsPacketLog, 'id' | 'time'>) => {
    const item: WsPacketLog = { id: nextLogId.current++, time: nowStamp(), ...entry };
    setMessages((prev) => [item, ...prev.slice(0, 299)]);
  };

  const disconnect = () => {
    clientRef.current?.end(true);
    clientRef.current = null;
    setConnState('disconnected');
    setSubs([]);
  };

  const connect = () => {
    if (clientRef.current) disconnect();
    setConnError(null);
    setConnState('connecting');
    const opts: IClientOptions = {
      clientId: clientId.trim() || randomClientId(),
      username: username.trim() || undefined,
      password: password || undefined,
      protocolVersion: protoVer === '5' ? 5 : 4,
      clean: cleanStart,
      keepalive: Math.max(5, Number(keepalive) || 60),
      reconnectPeriod: 3000,
      connectTimeout: 8000,
    };
    try {
      const client = mqtt.connect(url.trim(), opts);
      clientRef.current = client;
      client.on('connect', () => {
        setConnState('connected');
        setConnError(null);
        notify(t.wsClient.connectedToast);
      });
      client.on('reconnect', () => setConnState('reconnecting'));
      client.on('close', () => {
        if (clientRef.current === client) setConnState('disconnected');
      });
      client.on('error', (err) => {
        setConnError(err.message);
        notify(err.message, 'error');
      });
      client.on('message', (topic, payload, packet) => {
        const text = new TextDecoder().decode(payload);
        appendLog({ dir: 'in', topic, qos: packet.qos ?? 0, retain: Boolean(packet.retain), payload: text });
        setSubs((prev) => prev.map((s) => (mqttMatches(s.topic, topic) ? { ...s, count: s.count + 1 } : s)));
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : t.wsClient.connectFailed;
      setConnState('disconnected');
      setConnError(msg);
      notify(msg, 'error');
    }
  };

  const subscribeTopic = () => {
    const client = clientRef.current;
    const topic = subTopic.trim();
    if (!client || connState !== 'connected' || !topic) return;
    const qos = Number(subQos) as 0 | 1 | 2;
    client.subscribe(topic, { qos }, (err, granted) => {
      if (err || !granted?.length || granted[0]?.qos === 128) {
        notify(err?.message ?? t.wsClient.subscriptionRejected, 'error');
        return;
      }
      setSubs((prev) => {
        const idx = prev.findIndex((s) => s.topic === topic);
        if (idx >= 0) return prev.map((s, i) => (i === idx ? { ...s, qos } : s));
        return [...prev, { topic, qos, count: 0 }];
      });
      notify(t.wsClient.subscribedToast.replace('{topic}', topic));
    });
  };

  const unsubscribeTopic = (topic: string) => {
    clientRef.current?.unsubscribe(topic, (err) => {
      if (err) notify(err.message, 'error');
      else setSubs((prev) => prev.filter((s) => s.topic !== topic));
    });
  };

  const publishMsg = (topic: string, payload: string, qos: 0 | 1 | 2, retain: boolean) => {
    const client = clientRef.current;
    if (!client || connState !== 'connected') return;
    client.publish(topic, payload, { qos, retain }, (err) => {
      if (err) notify(err.message, 'error');
      else appendLog({ dir: 'out', topic, qos, retain, payload });
    });
  };

  const connected = connState === 'connected';
  const tone = connected ? 'ok' : connState === 'disconnected' ? 'neutral' : 'warn';
  const statusLabel =
    connected ? t.common.connected
      : connState === 'connecting' ? t.common.connecting
        : connState === 'reconnecting' ? t.common.reconnecting : t.common.disconnected;

  return (
    <div className="flex flex-col gap-5">
      <SectionHead title={t.wsClient.title} subtitle={t.wsClient.subtitle} />

      <Panel
        title={t.wsClient.connection}
        actions={
          <>
            <StatusTag label={statusLabel} tone={tone} />
            {connState === 'disconnected' ? (
              <button type="button" className="btn btn-primary" onClick={connect}>{t.wsClient.connect}</button>
            ) : (
              <button type="button" className="btn btn-danger" onClick={disconnect}>{t.wsClient.disconnect}</button>
            )}
          </>
        }
      >
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 mb-3">
          <Field label={t.wsClient.brokerUrl} className="sm:col-span-2">
            <input className="font-mono" value={url} onChange={(e) => setUrl(e.target.value)} disabled={connected} />
          </Field>
          <Field label={t.wsClient.clientId}>
            <div className="flex gap-1.5">
              <input className="font-mono" value={clientId} onChange={(e) => setClientId(e.target.value)} disabled={connected} />
              <button
                type="button"
                className="btn btn-subtle px-2"
                disabled={connected}
                onClick={() => setClientId(randomClientId())}
                aria-label={t.wsClient.randomize}
              >
                <Shuffle className="w-3.5 h-3.5" />
              </button>
            </div>
          </Field>
          <Field label={t.wsClient.protocol}>
            <select value={protoVer} onChange={(e) => setProtoVer(e.target.value as '5' | '4')} disabled={connected}>
              <option value="5">MQTT 5.0</option>
              <option value="4">MQTT 3.1.1</option>
            </select>
          </Field>
          <Field label={t.wsClient.username}>
            <input value={username} onChange={(e) => setUsername(e.target.value)} disabled={connected} placeholder={t.wsClient.optional} />
          </Field>
          <Field label={t.wsClient.password}>
            <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} disabled={connected} placeholder={t.wsClient.optional} />
          </Field>
          <Field label={t.wsClient.keepalive}>
            <input type="number" min={5} value={keepalive} onChange={(e) => setKeepalive(e.target.value)} disabled={connected} />
          </Field>
          <div className="flex items-end pb-1">
            <ToggleSwitch label={t.wsClient.cleanStart} checked={cleanStart} onChange={setCleanStart} disabled={connected} />
          </div>
        </div>
        {connError ? <p className="t-sm text-danger">{connError}</p> : null}
      </Panel>

      <div className="grid grid-cols-1 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.2fr)] gap-4 items-start">
        <div className="flex flex-col gap-4 min-w-0">
          <Panel title={t.wsClient.subscriptions}>
            <div className="grid grid-cols-1 sm:grid-cols-[1fr_92px_auto] gap-2.5 items-end mb-3">
              <Field label={t.wsClient.topicFilter}>
                <input className="font-mono" value={subTopic} onChange={(e) => setSubTopic(e.target.value)} />
              </Field>
              <Field label={t.wsClient.qos}>
                <select value={subQos} onChange={(e) => setSubQos(e.target.value as '0' | '1' | '2')}>
                  <option value="0">0</option>
                  <option value="1">1</option>
                  <option value="2">2</option>
                </select>
              </Field>
              <button type="button" disabled={!connected} className="btn btn-primary" onClick={subscribeTopic}>
                {t.wsClient.subscribe}
              </button>
            </div>
            {subs.length ? (
              <div className="overflow-x-auto">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th scope="col">{t.wsClient.topicFilter}</th>
                      <th scope="col">{t.wsClient.qos}</th>
                      <th scope="col">{t.wsClient.count}</th>
                      <th scope="col">{t.common.actions}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {subs.map((s) => (
                      <tr key={s.topic}>
                        <td className="font-mono">{s.topic}</td>
                        <td className="tabular-nums">{s.qos}</td>
                        <td className="tabular-nums">{s.count}</td>
                        <td>
                          <button type="button" className="btn btn-subtle" onClick={() => unsubscribeTopic(s.topic)}>
                            {t.wsClient.unsubscribe}
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="t-sm text-ink-2 py-2">{t.wsClient.noSubs}</p>
            )}
          </Panel>

          <WsPublishPanel connected={connected} onPublish={publishMsg} />
        </div>

        <WsMessageStream messages={messages} onClear={() => setMessages([])} />
      </div>
    </div>
  );
}
