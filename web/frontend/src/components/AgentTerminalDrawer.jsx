import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Banner, Button, Empty, Select, SideSheet, Space, Tag, Typography } from '@douyinfe/semi-ui';
import { IconCopy, IconPlay, IconPause, IconRefresh, IconClose, IconTerminal } from '@douyinfe/semi-icons';
import { api, getAuthToken, readStoredAuth } from '../lib/http';
import { useAuth } from '../lib/auth';
import { useT } from '../lib/i18n';
import { useInterval } from './hooks';
import { confirmAction, toastError, toastSuccess, toastWarning } from './ui';
import { createManagedXterm, serializePlainBuffer } from './XtermShell';
import './xterm-shell.css';

const { Text } = Typography;

const STATE_TAG_COLOR = {
    idle: 'green',
    running: 'blue',
    agent_busy: 'blue',
    awaiting_input: 'amber',
    operator_takeover: 'orange',
    exited: 'grey'
};

function buildSessionWsUrl(sessionId) {
    const proto = window.location.protocol === 'https:' ? 'wss://' : 'ws://';
    const token = getAuthToken() || readStoredAuth()?.token || '';
    const base = `${proto}${window.location.host}/api/terminal-sessions/${encodeURIComponent(sessionId)}/ws`;
    return token ? `${base}?token=${encodeURIComponent(token)}` : base;
}

export function extractTerminalSessionId(args, result) {
    const parseObj = val => {
        if (!val) return null;
        if (typeof val === 'object') return val;
        if (typeof val === 'string') {
            const trimmed = val.trim();
            if (trimmed.startsWith('{')) {
                try { return JSON.parse(trimmed); } catch { /* ignore */ }
            }
        }
        return null;
    };
    const argObj = parseObj(args);
    if (argObj?.session_id && typeof argObj.session_id === 'string') {
        return argObj.session_id.trim();
    }
    const resObj = parseObj(result);
    if (resObj?.session?.id && typeof resObj.session.id === 'string') {
        return resObj.session.id.trim();
    }
    if (resObj?.session_id && typeof resObj.session_id === 'string') {
        return resObj.session_id.trim();
    }
    if (typeof result === 'string') {
        const match = result.match(/"id"\s*:\s*"(pty-[A-Za-z0-9_-]+)"/i)
            || result.match(/\b(pty-[A-Za-z0-9_-]{6,})\b/);
        if (match?.[1]) return match[1];
    }
    return '';
}

export function useAgentTerminalSessions({ conversationId = '', assessmentId = '', enabled = true, pollMs = 8000 }) {
    const [sessions, setSessions] = useState([]);
    const [loading, setLoading] = useState(false);

    const reload = useCallback(async ({ silent = false } = {}) => {
        if (!enabled || (!conversationId && !assessmentId)) {
            setSessions([]);
            return [];
        }
        if (!silent) setLoading(true);
        try {
            const query = conversationId
                ? { conversation_id: conversationId }
                : { assessment_id: assessmentId };
            const res = await api.get('/terminal-sessions', query);
            const list = Array.isArray(res?.sessions) ? res.sessions : [];
            setSessions(list);
            return list;
        } catch {
            return [];
        } finally {
            if (!silent) setLoading(false);
        }
    }, [assessmentId, conversationId, enabled]);

    useEffect(() => {
        void reload({ silent: true });
    }, [reload]);

    useInterval(() => {
        if (!document.hidden && enabled && (conversationId || assessmentId)) {
            void reload({ silent: true });
        }
    }, enabled && (conversationId || assessmentId) ? pollMs : 0);

    const activeCount = useMemo(
        () => sessions.filter(item => item.state !== 'exited').length,
        [sessions]
    );
    const takeoverCount = useMemo(
        () => sessions.filter(item => item.state === 'operator_takeover').length,
        [sessions]
    );

    return {
        sessions,
        totalCount: sessions.length,
        activeCount,
        takeoverCount,
        loading,
        reload
    };
}

function LiveObserveTakeoverPane({ session, canTakeoverPerm, onStateUpdate }) {
    const t = useT();
    const containerRef = useRef(null);
    const managedRef = useRef(null);
    const wsRef = useRef(null);
    const closingRef = useRef(false);
    const lastReadOnlyWarnRef = useRef(0);
    const [connState, setConnState] = useState('connecting');
    const [viewerUserId, setViewerUserId] = useState('');
    const [serverCanTakeover, setServerCanTakeover] = useState(canTakeoverPerm);

    const sessionId = session?.id || '';
    const isOperatorTakeover = session?.state === 'operator_takeover';
    const holdsTakeover = isOperatorTakeover && (!session?.takeover_by || !viewerUserId || session.takeover_by === viewerUserId);
    const interactiveRef = useRef({ holdsTakeover, canWrite: Boolean(canTakeoverPerm && serverCanTakeover) });

    useEffect(() => {
        interactiveRef.current = {
            holdsTakeover,
            canWrite: Boolean(canTakeoverPerm && serverCanTakeover)
        };
    }, [holdsTakeover, canTakeoverPerm, serverCanTakeover]);

    const sendResize = useCallback(term => {
        const ws = wsRef.current;
        if (!interactiveRef.current.holdsTakeover) return;
        if (ws && ws.readyState === WebSocket.OPEN && term?.cols && term?.rows) {
            try {
                ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }));
            } catch {
                // ignore transient socket close
            }
        }
    }, []);

    const copyScreen = useCallback(async () => {
        const term = managedRef.current?.term;
        if (!term) return;
        const text = term.getSelection() || serializePlainBuffer(term);
        if (!text || !text.trim()) {
            toastWarning(t('agentTerminal.emptyCopy'));
            return;
        }
        try {
            await navigator.clipboard.writeText(text);
            toastSuccess(t('common.copied'));
        } catch (err) {
            toastError(err);
        }
    }, [t]);

    useEffect(() => {
        const container = containerRef.current;
        if (!container || !sessionId) return undefined;
        closingRef.current = false;
        let teardown = null;

        const mountTimer = setTimeout(() => {
            if (closingRef.current || !container.isConnected) return;

            const managed = createManagedXterm(container, {
                cursorStyle: 'block',
                fontSize: 13,
                lineHeight: 1.26,
                scrollback: 5000,
                onFit: sendResize
            });
            managedRef.current = managed;
            const { term, fit } = managed;
            const encoder = new TextEncoder();
            const decoder = new TextDecoder('utf-8');

            const writeAnsi = chunk => {
                if (!chunk || closingRef.current) return;
                term.write(chunk, () => {
                    try { term.scrollToBottom(); } catch { /* ignore */ }
                });
            };

            let ws = null;
            try {
                setConnState('connecting');
                ws = new WebSocket(buildSessionWsUrl(sessionId));
                ws.binaryType = 'arraybuffer';
                wsRef.current = ws;
            } catch (err) {
                setConnState('closed');
                term.writeln(`\r\n\x1b[31m[${String(err?.message || err)}]\x1b[0m`);
            }

            if (ws) {
                ws.onopen = () => {
                    if (closingRef.current) return;
                    setConnState('open');
                    fit();
                    sendResize(term);
                };

                ws.onmessage = event => {
                    if (closingRef.current) return;
                    setConnState('open');
                    if (event.data instanceof ArrayBuffer) {
                        writeAnsi(decoder.decode(event.data, { stream: true }));
                        return;
                    }
                    if (event.data instanceof Blob) {
                        event.data.arrayBuffer().then(buf => {
                            if (!closingRef.current) writeAnsi(decoder.decode(buf, { stream: true }));
                        }).catch(() => {});
                        return;
                    }
                    if (typeof event.data === 'string') {
                        const raw = event.data.trim();
                        if (raw.startsWith('{')) {
                            try {
                                const msg = JSON.parse(raw);
                                if (msg.type === 'session_state' && msg.session) {
                                    if (typeof msg.viewer_user_id === 'string') setViewerUserId(msg.viewer_user_id);
                                    if (typeof msg.can_takeover === 'boolean') setServerCanTakeover(msg.can_takeover);
                                    onStateUpdate?.(msg.session);
                                    return;
                                }
                                if (msg.type === 'pong') return;
                            } catch {
                                // fall through if non-JSON text
                            }
                        }
                        writeAnsi(event.data);
                    }
                };

                ws.onerror = () => {
                    if (!closingRef.current) setConnState('closed');
                };

                ws.onclose = () => {
                    if (closingRef.current) return;
                    setConnState('closed');
                    const tail = decoder.decode();
                    if (tail) writeAnsi(tail);
                };
            }

            const sendOperatorBytes = text => {
                if (!text) return;
                const { holdsTakeover: activeLock, canWrite } = interactiveRef.current;
                if (!activeLock || !canWrite) {
                    const now = Date.now();
                    if (now - lastReadOnlyWarnRef.current > 1600) {
                        lastReadOnlyWarnRef.current = now;
                        toastWarning(canWrite ? t('agentTerminal.observeReadOnlyHint') : t('agentTerminal.noTakeoverPerm'));
                    }
                    return;
                }
                const sock = wsRef.current;
                if (sock && sock.readyState === WebSocket.OPEN) {
                    try {
                        sock.send(encoder.encode(text));
                    } catch {
                        // ignore transient close
                    }
                }
            };

            const dataSub = term.onData(data => {
                sendOperatorBytes(data);
            });
            const resizeSub = term.onResize(() => sendResize(term));

            term.attachCustomKeyEventHandler(ev => {
                if (ev.type !== 'keydown') return true;
                if ((ev.ctrlKey || ev.metaKey) && !ev.shiftKey && ev.key.toLowerCase() === 'c' && term.hasSelection()) {
                    return true;
                }
                const isPaste = ((ev.ctrlKey || ev.metaKey) && !ev.shiftKey && !ev.altKey && ev.key.toLowerCase() === 'v')
                    || (ev.shiftKey && ev.key === 'Insert');
                if (isPaste && navigator.clipboard?.readText) {
                    ev.preventDefault();
                    navigator.clipboard.readText().then(text => {
                        if (text) sendOperatorBytes(text);
                    }).catch(() => {});
                    return false;
                }
                return true;
            });

            const focusTerm = () => term.focus();
            container.addEventListener('click', focusTerm);

            teardown = () => {
                dataSub.dispose();
                resizeSub.dispose();
                container.removeEventListener('click', focusTerm);
                try { ws?.close(); } catch { /* ignore */ }
                wsRef.current = null;
                managed.dispose();
                managedRef.current = null;
            };
        }, 0);

        return () => {
            closingRef.current = true;
            clearTimeout(mountTimer);
            teardown?.();
        };
    }, [sessionId, sendResize, onStateUpdate, t]);

    useEffect(() => {
        if (holdsTakeover && managedRef.current?.term) {
            sendResize(managedRef.current.term);
            managedRef.current.term.focus();
        }
    }, [holdsTakeover, sendResize]);

    const statusLabel = connState === 'open'
        ? (holdsTakeover ? t('agentTerminal.wsTakeoverLive') : t('agentTerminal.wsObserveLive'))
        : connState === 'connecting'
            ? t('agentTerminal.wsConnecting')
            : t('agentTerminal.wsClosed');

    return (
        <div className={`cs-xterm-shell cs-agent-pty-shell ${holdsTakeover ? 'is-takeover' : 'is-observe'}`}>
            <div ref={containerRef} className="cs-xterm-viewport-wrap cs-agent-pty-viewport" tabIndex={-1} />
            <div className="cs-xterm-toolbar">
                <div className="cs-xterm-toolbar-actions">
                    <button type="button" className="cs-xterm-btn" onClick={copyScreen}>
                        <IconCopy size="small" style={{ marginRight: 4, verticalAlign: 'middle' }} />
                        {t('common.copy')}
                    </button>
                    {session?.cwd ? (
                        <span className="cs-agent-pty-meta">CWD: {session.cwd}</span>
                    ) : null}
                    {(session?.last_prompt || session?.prompt_hint) ? (
                        <span className="cs-agent-pty-prompt">{session.last_prompt || session.prompt_hint}</span>
                    ) : null}
                </div>
                <span className={`cs-xterm-status ${holdsTakeover ? 'is-running' : ''}`}>
                    {statusLabel}
                </span>
            </div>
        </div>
    );
}

export default function AgentTerminalDrawer({
    visible,
    onClose,
    conversationId = '',
    assessmentId = '',
    filterConversationId = '',
    initialSessionId = '',
    onSessionsChanged
}) {
    const t = useT();
    const { hasPermission } = useAuth();
    const canTakeover = hasPermission('terminal:execute');
    const [sessions, setSessions] = useState([]);
    const [selectedId, setSelectedId] = useState('');
    const [loading, setLoading] = useState(false);
    const [actionBusy, setActionBusy] = useState('');

    const loadSessions = useCallback(async ({ silent = false } = {}) => {
        if (!conversationId && !assessmentId) return;
        if (!silent) setLoading(true);
        try {
            const query = conversationId
                ? { conversation_id: conversationId }
                : { assessment_id: assessmentId };
            const res = await api.get('/terminal-sessions', query);
            let list = Array.isArray(res?.sessions) ? res.sessions : [];
            if (filterConversationId) {
                const scoped = list.filter(item => item.conversation_id === filterConversationId);
                if (scoped.length > 0) list = scoped;
            }
            setSessions(list);
            onSessionsChanged?.();
        } catch (err) {
            if (!silent) toastError(err);
        } finally {
            if (!silent) setLoading(false);
        }
    }, [assessmentId, conversationId, filterConversationId, onSessionsChanged]);

    useEffect(() => {
        if (!visible) return;
        if (initialSessionId) setSelectedId(initialSessionId);
        void loadSessions({ silent: false });
    }, [visible, initialSessionId, loadSessions]);

    useInterval(() => {
        if (visible && !document.hidden) {
            void loadSessions({ silent: true });
        }
    }, visible ? 4000 : 0);

    useEffect(() => {
        if (!sessions.length) {
            setSelectedId('');
            return;
        }
        if (selectedId && sessions.some(item => item.id === selectedId)) {
            return;
        }
        if (initialSessionId && sessions.some(item => item.id === initialSessionId)) {
            setSelectedId(initialSessionId);
            return;
        }
        const preferred = sessions.find(item => item.state === 'operator_takeover')
            || sessions.find(item => item.state !== 'exited')
            || sessions[0];
        setSelectedId(preferred.id);
    }, [sessions, selectedId, initialSessionId]);

    const current = useMemo(
        () => sessions.find(item => item.id === selectedId) || null,
        [sessions, selectedId]
    );

    const handleWsStateUpdate = useCallback(updated => {
        if (!updated?.id) return;
        setSessions(prev => {
            const idx = prev.findIndex(item => item.id === updated.id);
            if (idx < 0) return [updated, ...prev];
            const copy = prev.slice();
            copy[idx] = { ...copy[idx], ...updated };
            return copy;
        });
    }, []);

    const toggleTakeover = async enable => {
        if (!current) return;
        setActionBusy(enable ? 'takeover' : 'handback');
        try {
            const res = await api.post(`/terminal-sessions/${encodeURIComponent(current.id)}/takeover`, { enable });
            if (res?.session) handleWsStateUpdate(res.session);
            if (enable) {
                toastSuccess(t('agentTerminal.takeoverSuccess'));
            } else {
                const rid = res?.handback_receipt_id;
                toastSuccess(rid
                    ? t('agentTerminal.handbackWithReceipt', { receipt: rid })
                    : t('agentTerminal.handbackSuccess'));
            }
            void loadSessions({ silent: true });
        } catch (err) {
            toastError(err);
            void loadSessions({ silent: true });
        } finally {
            setActionBusy('');
        }
    };

    const closeCurrentSession = () => {
        if (!current) return;
        confirmAction({
            title: t('agentTerminal.closeConfirmTitle'),
            content: t('agentTerminal.closeConfirmDesc'),
            okText: t('agentTerminal.closeBtn'),
            onOk: async () => {
                setActionBusy('close');
                try {
                    const res = await api.del(`/terminal-sessions/${encodeURIComponent(current.id)}`);
                    if (res?.session) handleWsStateUpdate(res.session);
                    toastSuccess(t('agentTerminal.closedSuccess'));
                    void loadSessions({ silent: true });
                } catch (err) {
                    toastError(err);
                } finally {
                    setActionBusy('');
                }
            }
        });
    };

    const stateLabel = state => t(`agentTerminal.states.${state || 'idle'}`);

    return (
        <SideSheet
            visible={visible}
            title={t('agentTerminal.drawerTitle')}
            width="min(960px, 100vw)"
            onCancel={onClose}
        >
            <div className="cs-agent-pty-drawer">
                <div className="cs-agent-pty-topbar">
                    <Space wrap spacing={8}>
                        {sessions.length > 0 ? (
                            <Select
                                value={selectedId}
                                style={{ minWidth: 280 }}
                                onChange={val => setSelectedId(val)}
                                optionList={sessions.map(item => ({
                                    value: item.id,
                                    label: `${item.title || item.label || item.id}${item.step_id ? ` [${item.step_id}]` : ''} · ${stateLabel(item.state)}`
                                }))}
                            />
                        ) : null}
                        {current ? (
                            <>
                                <Tag color={STATE_TAG_COLOR[current.state] || 'grey'}>
                                    {stateLabel(current.state)}
                                </Tag>
                                <Tag color={current.sandboxed ? 'cyan' : 'indigo'}>
                                    {current.sandboxed ? t('agentTerminal.modeSandbox') : t('agentTerminal.modeHost')}
                                </Tag>
                                {current.step_id ? (
                                    <Tag color="purple">{`${t('agentTerminal.stepPrefix')}: ${current.step_id}`}</Tag>
                                ) : null}
                            </>
                        ) : null}
                    </Space>
                    <Space wrap spacing={8}>
                        <Button
                            size="small"
                            icon={<IconRefresh />}
                            loading={loading}
                            onClick={() => loadSessions({ silent: false })}
                        >
                            {t('common.refresh')}
                        </Button>
                        {current && current.state !== 'exited' && canTakeover ? (
                            current.state === 'operator_takeover' ? (
                                <Button
                                    size="small"
                                    theme="solid"
                                    type="primary"
                                    icon={<IconPlay />}
                                    loading={actionBusy === 'handback'}
                                    disabled={Boolean(actionBusy)}
                                    onClick={() => toggleTakeover(false)}
                                >
                                    {t('agentTerminal.handbackBtn')}
                                </Button>
                            ) : (
                                <Button
                                    size="small"
                                    theme="solid"
                                    type="warning"
                                    icon={<IconPause />}
                                    loading={actionBusy === 'takeover'}
                                    disabled={Boolean(actionBusy) || current.state === 'running' || current.state === 'agent_busy'}
                                    onClick={() => toggleTakeover(true)}
                                >
                                    {t('agentTerminal.takeoverBtn')}
                                </Button>
                            )
                        ) : null}
                        {current && current.state !== 'exited' && canTakeover ? (
                            <Button
                                size="small"
                                type="danger"
                                theme="light"
                                icon={<IconClose />}
                                loading={actionBusy === 'close'}
                                disabled={Boolean(actionBusy)}
                                onClick={closeCurrentSession}
                            >
                                {t('agentTerminal.closeBtn')}
                            </Button>
                        ) : null}
                    </Space>
                </div>

                {!current ? (
                    <Empty
                        image={<IconTerminal size="extra-large" />}
                        title={t('agentTerminal.emptyTitle')}
                        description={t('agentTerminal.emptyDesc')}
                        style={{ padding: '48px 16px' }}
                    />
                ) : (
                    <>
                        <Banner
                            type={current.state === 'operator_takeover' ? 'warning' : 'info'}
                            bordered
                            closeIcon={null}
                            description={
                                current.state === 'operator_takeover'
                                    ? t('agentTerminal.bannerTakeover')
                                    : current.state === 'awaiting_input'
                                        ? t('agentTerminal.bannerAwaitingInput', { prompt: current.last_prompt || current.prompt_hint || '>' })
                                        : t('agentTerminal.bannerObserve')
                            }
                        />
                        <LiveObserveTakeoverPane
                            key={current.id}
                            session={current}
                            canTakeoverPerm={canTakeover}
                            onStateUpdate={handleWsStateUpdate}
                        />
                    </>
                )}
            </div>
        </SideSheet>
    );
}
