import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Banner, Button, Empty, SideSheet, Space, Spin, Tag, TextArea, Typography } from '@douyinfe/semi-ui';
import { IconArrowUp, IconDelete, IconRefresh, IconStop } from '@douyinfe/semi-icons';
import { api, getStream } from '../lib/http';
import { formatDateTime } from '../lib/format';
import { useT } from '../lib/i18n';
import { ErrorBanner, confirmAction, toastError, toastSuccess } from './ui';

const { Text } = Typography;

const STATUS_COLORS = {
    running: 'blue',
    completed: 'green',
    cancelled: 'amber',
    failed: 'red',
    interrupted: 'grey'
};

function makeClientRequestId() {
    if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
        return crypto.randomUUID();
    }
    return `btw-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
}

export function stripBtwPrefix(raw) {
    return String(raw || '').trim().replace(/^\/btw(?:\s+|$)/i, '').trim();
}

export default function SideQuestionDrawer({
    visible,
    onClose,
    title,
    scopeType = 'conversation',
    conversationId = '',
    assessmentId = '',
    stepId = '',
    canAsk = true,
    initialQuestion = '',
    onConsumedInitialQuestion
}) {
    const t = useT();
    const [items, setItems] = useState([]);
    const [nextCursor, setNextCursor] = useState(0);
    const [loading, setLoading] = useState(false);
    const [submitting, setSubmitting] = useState(false);
    const [error, setError] = useState(null);
    const [draft, setDraft] = useState('');
    const streamAbortRef = useRef(null);
    const subscribedIdRef = useRef('');
    const autoSentRef = useRef('');

    const basePath = useMemo(() => {
        if (scopeType === 'conversation' && conversationId) {
            return `/conversations/${encodeURIComponent(conversationId)}/side-questions`;
        }
        if (scopeType === 'assessment' && assessmentId) {
            return `/deep-assessments/${encodeURIComponent(assessmentId)}/side-questions`;
        }
        if (scopeType === 'step' && assessmentId && stepId) {
            return `/deep-assessments/${encodeURIComponent(assessmentId)}/steps/${encodeURIComponent(stepId)}/side-questions`;
        }
        return '';
    }, [scopeType, conversationId, assessmentId, stepId]);

    const closeStream = useCallback(() => {
        if (streamAbortRef.current) {
            streamAbortRef.current();
            streamAbortRef.current = null;
        }
        subscribedIdRef.current = '';
    }, []);

    const upsertItem = useCallback(updated => {
        if (!updated?.id) return;
        setItems(prev => {
            const idx = prev.findIndex(item => item.id === updated.id);
            if (idx === -1) return [updated, ...prev];
            const copy = [...prev];
            copy[idx] = { ...copy[idx], ...updated };
            return copy;
        });
    }, []);

    const subscribeToRequest = useCallback(reqId => {
        if (!reqId || subscribedIdRef.current === reqId) return;
        closeStream();
        subscribedIdRef.current = reqId;
        streamAbortRef.current = getStream(`/side-questions/${encodeURIComponent(reqId)}/events`, null, {
            onEvent: payload => {
                if (payload?.cleared) {
                    setItems([]);
                    setNextCursor(0);
                    closeStream();
                    return;
                }
                if (payload?.id) {
                    upsertItem(payload);
                    if (payload.status && payload.status !== 'running') {
                        closeStream();
                    }
                }
            },
            onClose: () => {
                subscribedIdRef.current = '';
                streamAbortRef.current = null;
            },
            onError: () => {
                subscribedIdRef.current = '';
                streamAbortRef.current = null;
            }
        });
    }, [closeStream, upsertItem]);

    const loadHistory = useCallback(async ({ before = 0, append = false } = {}) => {
        if (!basePath) return;
        setLoading(true);
        setError(null);
        try {
            const query = { limit: 20 };
            if (before > 0) query.before = before;
            const data = await api.get(basePath, query);
            const fetched = Array.isArray(data?.items) ? data.items : [];
            setItems(prev => (append ? [...prev, ...fetched] : fetched));
            setNextCursor(Number(data?.next_cursor) || 0);
            if (data?.current?.id && data.current.status === 'running') {
                subscribeToRequest(data.current.id);
            }
        } catch (err) {
            setError(err);
        } finally {
            setLoading(false);
        }
    }, [basePath, subscribeToRequest]);

    const sendQuestion = useCallback(async rawText => {
        if (!basePath || !canAsk || submitting) return;
        const cleaned = stripBtwPrefix(rawText);
        if (!cleaned) return;
        setSubmitting(true);
        setError(null);
        try {
            const res = await api.post(basePath, {
                question: cleaned,
                client_request_id: makeClientRequestId()
            });
            const reqObj = res?.request;
            if (reqObj?.id) {
                upsertItem(reqObj);
                if (reqObj.status === 'running') {
                    subscribeToRequest(reqObj.id);
                }
            }
            setDraft('');
        } catch (err) {
            setError(err);
            toastError(err, t('sideQuestion.sendFailed'));
        } finally {
            setSubmitting(false);
        }
    }, [basePath, canAsk, submitting, subscribeToRequest, t, upsertItem]);

    useEffect(() => {
        if (!visible || !basePath) {
            closeStream();
            return undefined;
        }
        void loadHistory();
        return () => closeStream();
    }, [visible, basePath, closeStream, loadHistory]);

    useEffect(() => {
        if (!visible || !basePath || !initialQuestion) return;
        const cleaned = stripBtwPrefix(initialQuestion);
        onConsumedInitialQuestion?.();
        if (!cleaned) return;
        const sig = `${basePath}::${cleaned}`;
        if (autoSentRef.current === sig) return;
        autoSentRef.current = sig;
        void sendQuestion(cleaned);
    }, [visible, basePath, initialQuestion, onConsumedInitialQuestion, sendQuestion]);

    const activeItem = useMemo(
        () => items.find(item => item.status === 'running') || null,
        [items]
    );

    const orderedItems = useMemo(
        () => [...items].sort((a, b) => (Number(a.ordinal) || 0) - (Number(b.ordinal) || 0)),
        [items]
    );

    const cancelActive = async () => {
        if (!activeItem?.id) return;
        try {
            await api.post(`/side-questions/${encodeURIComponent(activeItem.id)}/cancel`);
            closeStream();
            await loadHistory();
        } catch (err) {
            toastError(err, t('sideQuestion.cancelFailed'));
        }
    };

    const clearHistory = () => {
        if (!basePath) return;
        confirmAction({
            title: t('sideQuestion.clearConfirmTitle'),
            content: t('sideQuestion.clearConfirmDesc'),
            okText: t('sideQuestion.clearBtn'),
            onOk: async () => {
                try {
                    closeStream();
                    await api.del(basePath);
                    setItems([]);
                    setNextCursor(0);
                    toastSuccess(t('sideQuestion.clearedToast'));
                } catch (err) {
                    toastError(err, t('sideQuestion.clearFailed'));
                }
            }
        });
    };

    const statusLabel = status => t(`sideQuestion.status.${status || 'completed'}`);

    return (
        <SideSheet
            visible={Boolean(visible && basePath)}
            title={title || t('sideQuestion.drawerTitle')}
            width="min(640px, 100vw)"
            onCancel={onClose}
        >
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12, height: '100%' }}>
                <Banner
                    type="info"
                    bordered
                    closeIcon={null}
                    description={t('sideQuestion.nonIntrusiveBanner')}
                />

                <Space wrap style={{ justifyContent: 'space-between' }}>
                    <Space>
                        <Button
                            size="small"
                            icon={<IconRefresh />}
                            loading={loading}
                            onClick={() => loadHistory()}
                        >
                            {t('common.refresh')}
                        </Button>
                        {nextCursor > 0 && (
                            <Button
                                size="small"
                                loading={loading}
                                onClick={() => loadHistory({ before: nextCursor, append: true })}
                            >
                                {t('sideQuestion.loadEarlier')}
                            </Button>
                        )}
                    </Space>
                    {canAsk && items.length > 0 && (
                        <Button
                            size="small"
                            type="danger"
                            theme="borderless"
                            icon={<IconDelete />}
                            onClick={clearHistory}
                        >
                            {t('sideQuestion.clearBtn')}
                        </Button>
                    )}
                </Space>

                <ErrorBanner error={error} />

                <div style={{ flex: 1, overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: 12, paddingRight: 4 }}>
                    {loading && items.length === 0 ? (
                        <div style={{ padding: 32, textAlign: 'center' }}><Spin /></div>
                    ) : orderedItems.length === 0 ? (
                        <Empty description={t('sideQuestion.emptyHint')} style={{ padding: '32px 0' }} />
                    ) : (
                        orderedItems.map(item => (
                            <div
                                key={item.id}
                                style={{
                                    border: '1px solid var(--semi-color-border)',
                                    borderRadius: 8,
                                    padding: 12,
                                    background: 'var(--semi-color-fill-0)'
                                }}
                            >
                                <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8, marginBottom: 6, flexWrap: 'wrap' }}>
                                    <Space spacing={6}>
                                        <Tag size="small" color="cyan">/btw #{item.ordinal}</Tag>
                                        <Tag size="small" color={STATUS_COLORS[item.status] || 'grey'}>
                                            {statusLabel(item.status)}
                                        </Tag>
                                        {item.model_label ? <Text type="tertiary" size="small">{item.model_label}</Text> : null}
                                    </Space>
                                    {item.created_at ? (
                                        <Text type="tertiary" size="small">{formatDateTime(item.created_at)}</Text>
                                    ) : null}
                                </div>
                                <div style={{ fontWeight: 600, marginBottom: 8, whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>
                                    {item.question}
                                </div>
                                {item.status === 'running' ? (
                                    <Space>
                                        <Spin size="small" />
                                        <Text type="tertiary" size="small">{t('sideQuestion.answering')}</Text>
                                    </Space>
                                ) : item.error_message && !item.answer ? (
                                    <Text type="danger" size="small">{item.error_message}</Text>
                                ) : (
                                    <div style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', lineHeight: 1.6 }}>
                                        {item.answer || '—'}
                                    </div>
                                )}
                            </div>
                        ))
                    )}
                </div>

                {canAsk && (
                    <div style={{ borderTop: '1px solid var(--semi-color-border)', paddingTop: 12 }}>
                        <TextArea
                            value={draft}
                            onChange={setDraft}
                            autosize={{ minRows: 2, maxRows: 5 }}
                            disabled={Boolean(activeItem)}
                            placeholder={t('sideQuestion.inputPlaceholder')}
                            onKeyDown={e => {
                                if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent?.isComposing) {
                                    e.preventDefault();
                                    if (!activeItem && draft.trim()) {
                                        void sendQuestion(draft);
                                    }
                                }
                            }}
                        />
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: 8 }}>
                            <Text type="tertiary" size="small">{t('sideQuestion.readOnlyFooter')}</Text>
                            {activeItem ? (
                                <Button
                                    type="danger"
                                    icon={<IconStop />}
                                    onClick={cancelActive}
                                >
                                    {t('sideQuestion.stopBtn')}
                                </Button>
                            ) : (
                                <Button
                                    theme="solid"
                                    type="primary"
                                    icon={<IconArrowUp />}
                                    loading={submitting}
                                    disabled={!stripBtwPrefix(draft)}
                                    onClick={() => sendQuestion(draft)}
                                >
                                    {t('sideQuestion.askBtn')}
                                </Button>
                            )}
                        </div>
                    </div>
                )}
            </div>
        </SideSheet>
    );
}
