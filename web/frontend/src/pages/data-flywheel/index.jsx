import { useCallback, useMemo, useState } from 'react';
import {
    Banner, Button, Checkbox, Input, Select, Space, Switch, Tabs, Tag, TextArea, Typography
} from '@douyinfe/semi-ui';
import {
    IconCheckCircleStroked, IconDelete, IconDownload, IconEdit, IconPlay, IconRefresh, IconSearch, IconSync, IconUndo
} from '@douyinfe/semi-icons';
import { api, downloadFile } from '../../lib/http';
import { useAuth } from '../../lib/auth';
import { useT } from '../../lib/i18n';
import { modelChannelName } from '../../lib/model-channel';
import { useDebounced, useResource } from '../../components/hooks';
import {
    DataTable, Drawer, ErrorBanner, KeyValueList, MarkdownView, PageHeader, SectionCard, StatGrid,
    confirmAction, toastError, toastSuccess
} from '../../components/ui';
import { formatDateTime, formatNumber } from '../../lib/format';
import './page.css';

const { Text } = Typography;

function safeParseJSON(raw, fallback) {
    if (!raw) return fallback;
    if (typeof raw === 'object') return raw;
    try {
        return JSON.parse(raw);
    } catch {
        return fallback;
    }
}

function pct(val) {
    const num = Number(val || 0);
    return `${(num * 100).toFixed(1)}%`;
}

function healthTag(t, status) {
    switch (status) {
        case 'boosted':
            return <Tag color="green" size="small">{t('flywheel.healthBoosted', null, '实战提权')}</Tag>;
        case 'needs_review':
            return <Tag color="amber" size="small">{t('flywheel.healthNeedsReview', null, '高误报待审')}</Tag>;
        case 'deprecated':
            return <Tag color="grey" size="small">{t('flywheel.healthDeprecated', null, '已降权归档')}</Tag>;
        default:
            return <Tag color="blue" size="small">{t('flywheel.healthHealthy', null, '正常生效')}</Tag>;
    }
}

function candidateStatusTag(t, status) {
    switch (status) {
        case 'published':
            return <Tag color="green" size="small">{t('flywheel.statusPublished', null, '已入全局库')}</Tag>;
        case 'rejected':
            return <Tag color="red" size="small">{t('flywheel.statusRejected', null, '已驳回')}</Tag>;
        case 'rolled_back':
            return <Tag color="grey" size="small">{t('flywheel.statusRolledBack', null, '已回滚')}</Tag>;
        default:
            return <Tag color="cyan" size="small">{t('flywheel.statusDraft', null, '待审核草稿')}</Tag>;
    }
}

export default function DataFlywheelPage() {
    const t = useT();
    const { hasPermission } = useAuth();
    const canWrite = hasPermission('flywheel:write');
    const canPublishKB = hasPermission('knowledge:write');
    const canPublishSkill = hasPermission('skills:write');

    const [activeTab, setActiveTab] = useState('overview');

    // Tab 2: Candidate filters & review drawer
    const [candStatus, setCandStatus] = useState('');
    const [candKind, setCandKind] = useState('');
    const [candSearch, setCandSearch] = useState('');
    const debouncedCandSearch = useDebounced(candSearch, 280);
    const [candPage, setCandPage] = useState(1);
    const [candPageSize, setCandPageSize] = useState(20);
    const [selectedCand, setSelectedCand] = useState(null);
    const [selectedRev, setSelectedRev] = useState(null);
    const [editDraft, setEditDraft] = useState(null);
    const [candBusy, setCandBusy] = useState(false);

    // Tab 3: Tactical routing filters & override drawer
    const [fpFilter, setFpFilter] = useState('');
    const [routingEditor, setRoutingEditor] = useState(null);
    const [routingSaving, setRoutingSaving] = useState(false);

    // Tab 4: Dataset export & offline replay benchmark
    const [dsKind, setDsKind] = useState('sft');
    const [dsFormat, setDsFormat] = useState('openai_jsonl');
    const [dsPrune, setDsPrune] = useState(true);
    const [dsPreview, setDsPreview] = useState(null);
    const [dsBusy, setDsBusy] = useState(false);

    const [evalRunName, setEvalRunName] = useState('');
    const [evalChannelId, setEvalChannelId] = useState('');
    const [evalFlywheelOn, setEvalFlywheelOn] = useState(true);
    const [evalRunning, setEvalRunning] = useState(false);
    const [selectedEvalRun, setSelectedEvalRun] = useState(null);

    // Historical backfill drawer
    const [backfillOpen, setBackfillOpen] = useState(false);
    const [backfillUseLLM, setBackfillUseLLM] = useState(false);
    const [backfillChannelId, setBackfillChannelId] = useState('');
    const [backfillBusy, setBackfillBusy] = useState(false);

    const overview = useResource(() => api.get('/flywheel/overview'), []);
    const candidates = useResource(
        () => api.get('/flywheel/candidates', {
            status: candStatus || undefined,
            target_kind: candKind || undefined,
            search: debouncedCandSearch || undefined,
            limit: candPageSize,
            offset: (candPage - 1) * candPageSize
        }),
        [candStatus, candKind, debouncedCandSearch, candPage, candPageSize]
    );
    const routing = useResource(
        () => api.get('/flywheel/routing/profiles', {
            fingerprint: fpFilter.trim() || undefined,
            min_calls: 1
        }),
        [fpFilter]
    );
    const evalCases = useResource(() => api.get('/flywheel/eval/cases'), []);
    const evalRuns = useResource(() => api.get('/flywheel/eval/runs'), []);
    const channelsRes = useResource(
        () => (hasPermission('config:read') ? api.get('/config') : Promise.resolve(null)),
        [hasPermission]
    );

    const channelOptions = useMemo(() => {
        const raw = channelsRes.data?.ai?.channels;
        const opts = [{ value: '', label: t('flywheel.defaultChannel', null, '系统默认 AI 通道') }];
        if (Array.isArray(raw)) {
            for (const ch of raw) {
                if (ch?.id) {
                    opts.push({ value: ch.id, label: `${modelChannelName(ch.id, ch)}${ch.model ? ` (${ch.model})` : ''}` });
                }
            }
        } else if (raw && typeof raw === 'object') {
            for (const [id, ch] of Object.entries(raw)) {
                if (id && ch && typeof ch === 'object') {
                    opts.push({ value: id, label: `${modelChannelName(id, ch)}${ch.model ? ` (${ch.model})` : ''}` });
                }
            }
        }
        return opts;
    }, [channelsRes.data, t]);

    const reloadAll = useCallback(() => {
        overview.reload();
        candidates.reload();
        routing.reload();
        evalCases.reload();
        evalRuns.reload();
    }, [candidates, evalCases, evalRuns, overview, routing]);

    const handleRunBackfill = async () => {
        setBackfillBusy(true);
        try {
            const res = await api.post('/flywheel/backfill', {
                use_llm: backfillUseLLM,
                ai_channel_id: backfillUseLLM ? backfillChannelId : ''
            });
            toastSuccess(t(
                'flywheel.backfillSuccess',
                {
                    created: res?.candidates_created || 0,
                    refined: res?.candidates_refined || 0,
                    outcomes: res?.tool_outcomes_backfilled || 0,
                    attributed: res?.findings_attributed || 0
                },
                '历史存量同步完成：新增草稿 {{created}} · 精炼 {{refined}} · 路由样本 +{{outcomes}} · 漏洞归因 {{attributed}}'
            ));
            setBackfillOpen(false);
            reloadAll();
        } catch (err) {
            toastError(err);
        } finally {
            setBackfillBusy(false);
        }
    };

    const openCandidateDrawer = useCallback(async (row) => {
        try {
            const res = await api.get(`/flywheel/candidates/${encodeURIComponent(row.id)}`);
            const cand = res?.candidate || row;
            setSelectedCand(cand);
            setSelectedRev(res?.revision || null);
            setEditDraft({
                category: cand.category || '',
                slug: cand.slug || '',
                title: cand.title || '',
                summary: cand.summary || '',
                sanitized_content: cand.sanitized_content || ''
            });
        } catch (err) {
            toastError(err);
        }
    }, []);

    const handleSaveCandidateDraft = async () => {
        if (!selectedCand || !editDraft) return;
        setCandBusy(true);
        try {
            const res = await api.put(`/flywheel/candidates/${encodeURIComponent(selectedCand.id)}`, editDraft);
            const updated = res?.candidate;
            if (updated) {
                setSelectedCand(updated);
                setEditDraft({
                    category: updated.category || '',
                    slug: updated.slug || '',
                    title: updated.title || '',
                    summary: updated.summary || '',
                    sanitized_content: updated.sanitized_content || ''
                });
            }
            toastSuccess(t('flywheel.draftSaved', null, '草稿已保存并完成确定性脱敏复检'));
            candidates.reload();
            overview.reload();
        } catch (err) {
            toastError(err);
        } finally {
            setCandBusy(false);
        }
    };

    const handlePublishCandidate = async () => {
        if (!selectedCand) return;
        setCandBusy(true);
        try {
            if (editDraft) {
                await api.put(`/flywheel/candidates/${encodeURIComponent(selectedCand.id)}`, editDraft);
            }
            const res = await api.post(`/flywheel/candidates/${encodeURIComponent(selectedCand.id)}/publish`, {
                note: 'Web 工作台人工审核发布'
            });
            toastSuccess(res?.index_notice || t('flywheel.publishSuccess', null, '已发布至全局能力库并建立飞轮版本快照'));
            setSelectedCand(res?.candidate || selectedCand);
            setSelectedRev(res?.revision || null);
            candidates.reload();
            overview.reload();
        } catch (err) {
            toastError(err);
        } finally {
            setCandBusy(false);
        }
    };

    const handleRejectCandidate = async () => {
        if (!selectedCand) return;
        setCandBusy(true);
        try {
            const res = await api.post(`/flywheel/candidates/${encodeURIComponent(selectedCand.id)}/reject`, {
                note: '人工审阅驳回'
            });
            setSelectedCand(res?.candidate || null);
            toastSuccess(t('flywheel.rejectedSuccess', null, '已驳回该候选草稿'));
            candidates.reload();
            overview.reload();
        } catch (err) {
            toastError(err);
        } finally {
            setCandBusy(false);
        }
    };

    const handleRollbackRevision = async () => {
        const revId = selectedRev?.id || selectedCand?.published_revision_id;
        if (!revId) return;
        confirmAction({
            title: t('flywheel.confirmRollback', null, '确认回滚该已发布经验版本？'),
            content: t('flywheel.confirmRollbackDesc', null, '回滚将恢复发布前的知识库条目或 SKILL.md 文件（首次新增条目将被移除）。'),
            danger: true,
            onOk: async () => {
                setCandBusy(true);
                try {
                    await api.post(`/flywheel/revisions/${encodeURIComponent(revId)}/rollback`, {});
                    toastSuccess(t('flywheel.rollbackSuccess', null, '已回滚至上一版本'));
                    setSelectedCand(null);
                    setSelectedRev(null);
                    candidates.reload();
                    overview.reload();
                } catch (err) {
                    toastError(err);
                } finally {
                    setCandBusy(false);
                }
            }
        });
    };

    const handleItemFeedback = async (row, vote, manualOverride = '') => {
        try {
            await api.post('/flywheel/items/feedback', {
                item_kind: row.item_kind,
                item_id: row.item_id,
                title: row.title,
                vote,
                manual_override: manualOverride
            });
            toastSuccess(t('flywheel.feedbackSaved', null, '效用评价已更新'));
            overview.reload();
        } catch (err) {
            toastError(err);
        }
    };

    const handleSaveRoutingOverride = async () => {
        if (!routingEditor) return;
        setRoutingSaving(true);
        try {
            await api.put('/flywheel/routing/profiles', {
                tech_fingerprint: routingEditor.tech_fingerprint,
                tool_name: routingEditor.tool_name,
                disabled: Boolean(routingEditor.disabled),
                custom_hint: routingEditor.custom_hint || ''
            });
            toastSuccess(t('flywheel.routingSaved', null, '战术路由策略已更新'));
            setRoutingEditor(null);
            routing.reload();
        } catch (err) {
            toastError(err);
        } finally {
            setRoutingSaving(false);
        }
    };

    const handlePreviewDataset = async () => {
        setDsBusy(true);
        try {
            const res = await api.post('/flywheel/datasets/preview', {
                kind: dsKind,
                format: dsFormat,
                prune_dead_ends: dsPrune
            });
            setDsPreview(res);
        } catch (err) {
            toastError(err);
        } finally {
            setDsBusy(false);
        }
    };

    const handleExportDataset = async () => {
        setDsBusy(true);
        try {
            await downloadFile('/flywheel/datasets/export', {
                method: 'POST',
                body: {
                    kind: dsKind,
                    format: dsFormat,
                    prune_dead_ends: dsPrune
                }
            });
            toastSuccess(t('flywheel.exportSuccess', null, '脱敏数据集导出完成'));
            overview.reload();
        } catch (err) {
            toastError(err);
        } finally {
            setDsBusy(false);
        }
    };

    const handleRunEvaluation = async () => {
        setEvalRunning(true);
        try {
            const res = await api.post('/flywheel/eval/runs', {
                name: evalRunName.trim() || `${evalFlywheelOn ? 'Flywheel ON' : 'Baseline OFF'} 回归评测`,
                ai_channel_id: evalChannelId,
                flywheel_enabled: evalFlywheelOn
            });
            toastSuccess(t('flywheel.evalCompleted', null, '离线回放评测已完成'));
            evalRuns.reload();
            overview.reload();
            if (res?.eval_run) {
                setSelectedEvalRun(res.eval_run);
            }
        } catch (err) {
            toastError(err);
        } finally {
            setEvalRunning(false);
        }
    };

    const handleDeleteEvalCase = (row) => {
        confirmAction({
            title: t('flywheel.deleteEvalCase', null, '确认移除该离线评测用例？'),
            danger: true,
            onOk: async () => {
                try {
                    await api.del(`/flywheel/eval/cases/${encodeURIComponent(row.id)}`);
                    toastSuccess(t('common.deleted', null, '已删除'));
                    evalCases.reload();
                    overview.reload();
                } catch (err) {
                    toastError(err);
                }
            }
        });
    };

    const ov = overview.data || {};
    const metrics = [
        {
            id: 'precision',
            label: t('flywheel.metricPrecision', null, '已核实漏洞准确率'),
            value: pct(ov.overall_precision_rate || 0),
            detail: `${t('flywheel.confirmed', null, '确认')} ${formatNumber(ov.confirmed_findings || 0)} / ${t('flywheel.falsePositive', null, '误报')} ${formatNumber(ov.false_positive_findings || 0)}`,
            tone: 'success',
            loading: overview.loading
        },
        {
            id: 'candidates',
            label: t('flywheel.metricCandidates', null, '飞轮候选经验池'),
            value: formatNumber(ov.draft_candidates || 0),
            detail: `${t('flywheel.statusPublished', null, '已入库')} ${formatNumber(ov.published_candidates || 0)} · ${t('flywheel.clickReview', null, '点击审核草稿')}`,
            tone: (ov.draft_candidates || 0) > 0 ? 'warning' : 'primary',
            onClick: () => setActiveTab('candidates'),
            loading: overview.loading
        },
        {
            id: 'boosted',
            label: t('flywheel.metricBoosted', null, '实战提权知识 / Skill'),
            value: formatNumber(ov.boosted_items || 0),
            detail: `${t('flywheel.needsReviewCount', null, '待治理低效项')} ${formatNumber(ov.needs_review_items || 0)}`,
            tone: 'primary',
            loading: overview.loading
        },
        {
            id: 'routing',
            label: t('flywheel.metricRouting', null, '工具战术路由画像'),
            value: formatNumber(ov.active_fingerprints || 0),
            detail: `${t('flywheel.trackedCalls', null, '累计遥测样本')} ${formatNumber(ov.tracked_tool_outcomes || 0)} · ${t('flywheel.evalCases', null, '评测基准')} ${formatNumber(ov.eval_case_count || 0)}`,
            onClick: () => setActiveTab('routing'),
            loading: overview.loading
        }
    ];

    const metricColumns = [
        {
            title: t('flywheel.colKind', null, '类型'),
            dataIndex: 'item_kind',
            width: 82,
            render: v => <Tag size="small">{v}</Tag>
        },
        {
            title: t('flywheel.colTitle', null, '条目名称'),
            dataIndex: 'title',
            ellipsis: true,
            render: (v, r) => {
                const label = v || r.item_id || '—';
                return <span title={label}>{label}</span>;
            }
        },
        {
            title: t('flywheel.colUtility', null, '贝叶斯效用分'),
            dataIndex: 'utility_score',
            width: 98,
            render: v => <strong>{Number(v || 0.5).toFixed(3)}</strong>
        },
        {
            title: t('flywheel.colOutcomes', null, '真阳 / 误报 / 曝光'),
            key: 'outcomes',
            width: 128,
            render: (_, r) => `${r.confirmed_outcomes || 0} / ${r.fp_outcomes || 0} / ${r.exposures || 0}`
        },
        {
            title: t('flywheel.colHealth', null, '状态'),
            dataIndex: 'health_status',
            width: 102,
            render: v => healthTag(t, v)
        },
        ...(canWrite ? [{
            title: t('common.actions', null, '操作'),
            key: 'actions',
            width: 162,
            render: (_, r) => (
                <Space spacing={2}>
                    <Button size="small" theme="borderless" onClick={() => handleItemFeedback(r, 'upvote')}>
                        👍 {r.manual_upvotes || 0}
                    </Button>
                    <Button size="small" theme="borderless" onClick={() => handleItemFeedback(r, 'downvote')}>
                        👎 {r.manual_downvotes || 0}
                    </Button>
                    {r.health_status !== 'deprecated' ? (
                        <Button size="small" type="warning" theme="borderless" onClick={() => handleItemFeedback(r, '', 'deprecated')}>
                            {t('flywheel.deprecate', null, '降权')}
                        </Button>
                    ) : (
                        <Button size="small" theme="borderless" onClick={() => handleItemFeedback(r, '', 'clear')}>
                            {t('flywheel.restore', null, '恢复')}
                        </Button>
                    )}
                </Space>
            )
        }] : [])
    ];
    const metricScrollX = 82 + 168 + 98 + 128 + 102 + (canWrite ? 162 : 0);

    const candidateColumns = [
        {
            title: t('flywheel.colTargetKind', null, '形态'),
            dataIndex: 'target_kind',
            width: 152,
            render: (v, r) => (
                <Space spacing={4}>
                    <Tag size="small" color={v === 'skill' ? 'purple' : 'blue'}>
                        {v === 'skill' ? 'SKILL.md' : t('flywheel.kindKnowledge', null, '知识卡片')}
                    </Tag>
                    <Tag size="small" color={r.verdict_polarity === 'negative' ? 'amber' : 'green'} type="light">
                        {r.verdict_polarity === 'negative' ? t('flywheel.polarityNegative', null, '误报排除') : t('flywheel.polarityPositive', null, '正向验证')}
                    </Tag>
                </Space>
            )
        },
        {
            title: t('flywheel.colCategory', null, '分类'),
            dataIndex: 'category',
            width: 140
        },
        {
            title: t('flywheel.colTitle', null, '脱敏标题与摘要'),
            dataIndex: 'title',
            render: (v, r) => (
                <div>
                    <div style={{ fontWeight: 600 }}>{v}</div>
                    {r.summary ? <Text type="tertiary" size="small">{r.summary}</Text> : null}
                </div>
            )
        },
        {
            title: t('flywheel.colRedaction', null, '脱敏门禁'),
            dataIndex: 'redaction_passed',
            width: 120,
            render: passed => (
                passed
                    ? <Tag color="green" size="small">{t('flywheel.redactionPass', null, '零残留通过')}</Tag>
                    : <Tag color="red" size="small">{t('flywheel.redactionWarn', null, '需清理残留')}</Tag>
            )
        },
        {
            title: t('flywheel.colStatus', null, '状态'),
            dataIndex: 'status',
            width: 115,
            render: v => candidateStatusTag(t, v)
        },
        {
            title: t('common.updatedAt', null, '更新时间'),
            dataIndex: 'updated_at',
            width: 165,
            render: v => formatDateTime(v)
        },
        {
            title: t('common.actions', null, '操作'),
            key: 'actions',
            width: 130,
            render: (_, r) => (
                <Button size="small" icon={<IconEdit />} onClick={() => openCandidateDrawer(r)}>
                    {r.status === 'draft' ? t('flywheel.reviewAndPublish', null, '审核发布') : t('common.view', null, '查看')}
                </Button>
            )
        }
    ];

    const routingColumns = [
        {
            title: t('flywheel.colFingerprint', null, '技术栈 / WAF 指纹'),
            dataIndex: 'tech_fingerprint',
            width: 180,
            render: v => <Tag color="cyan" size="small">{v}</Tag>
        },
        {
            title: t('flywheel.colTool', null, '工具名称'),
            dataIndex: 'tool_name',
            width: 160,
            render: v => <code>{v}</code>
        },
        {
            title: t('flywheel.colCalls', null, '样本数'),
            dataIndex: 'total_calls',
            width: 90
        },
        {
            title: t('flywheel.colProductiveRate', null, '有效产出率'),
            dataIndex: 'productive_rate',
            width: 130,
            render: (v, r) => (
                <span>
                    <strong>{pct(v)}</strong> <Text type="tertiary" size="small">({r.productive_calls}/{r.total_calls})</Text>
                </span>
            )
        },
        {
            title: t('flywheel.colFrictionRate', null, '拦截 / 超时阻力'),
            dataIndex: 'friction_rate',
            width: 160,
            render: (v, r) => (
                <span>
                    <Text type={v >= 0.45 ? 'danger' : 'secondary'}>{pct(v)}</Text>
                    <Text type="tertiary" size="small">{` (WAF:${r.waf_blocked_calls} TO:${r.timeout_calls})`}</Text>
                </span>
            )
        },
        {
            title: t('flywheel.colDuration', null, '均耗时'),
            dataIndex: 'avg_duration_ms',
            width: 100,
            render: v => `${formatNumber(v || 0)} ms`
        },
        {
            title: t('flywheel.colHint', null, '路由策略 / 自定义覆盖'),
            dataIndex: 'custom_hint',
            render: (v, r) => (
                r.disabled
                    ? <Tag color="grey" size="small">{t('flywheel.disabledHint', null, '已屏蔽注入')}</Tag>
                    : (v ? <Text size="small">{v}</Text> : <Text type="tertiary" size="small">{t('flywheel.autoGenerated', null, '按阈值自动装配')}</Text>)
            )
        },
        ...(canWrite ? [{
            title: t('common.actions', null, '操作'),
            key: 'actions',
            width: 110,
            render: (_, r) => (
                <Button size="small" icon={<IconEdit />} onClick={() => setRoutingEditor({ ...r })}>
                    {t('flywheel.configure', null, '调优')}
                </Button>
            )
        }] : [])
    ];
    const routingScrollX = 180 + 160 + 90 + 130 + 160 + 100 + 210 + (canWrite ? 110 : 0);

    const redactionReport = useMemo(
        () => safeParseJSON(selectedCand?.redaction_report_json, {}),
        [selectedCand?.redaction_report_json]
    );
    const canPublishSelected = Boolean(
        selectedCand &&
        selectedCand.status !== 'published' &&
        selectedCand.redaction_passed &&
        ((selectedCand.target_kind === 'knowledge' && canPublishKB) ||
         (selectedCand.target_kind === 'skill' && canPublishSkill))
    );

    const selectedRunDetails = useMemo(
        () => safeParseJSON(selectedEvalRun?.details_json, []),
        [selectedEvalRun?.details_json]
    );

    const hasUnbackfilledHistoricalFindings = Boolean(
        !overview.loading &&
        canWrite &&
        ((ov.confirmed_findings || 0) + (ov.false_positive_findings || 0) > 0) &&
        ((ov.draft_candidates || 0) + (ov.published_candidates || 0) === 0) &&
        ((ov.tracked_tool_outcomes || 0) === 0)
    );

    return (
        <div className="flywheel-page">
            <PageHeader
                title={t('flywheel.pageTitle', null, '数据飞轮')}
                description={t('flywheel.pageDesc', null, '汇聚真实执行回执与五维对抗复核信号，驱动知识/Skill 自进化、工具战术路由优化及 SFT/DPO 轨迹蒸馏与离线回归评测。')}
                extra={(
                    <Space wrap>
                        {canWrite && (
                            <Button icon={<IconSync />} loading={backfillBusy} onClick={() => setBackfillOpen(true)}>
                                {t('flywheel.backfillBtn', null, '同步历史存量')}
                            </Button>
                        )}
                        <Button icon={<IconRefresh />} onClick={reloadAll}>
                            {t('common.refresh', null, '刷新')}
                        </Button>
                    </Space>
                )}
            />

            <ErrorBanner error={overview.error} onRetry={overview.reload} />
            {hasUnbackfilledHistoricalFindings && (
                <Banner
                    type="info"
                    bordered
                    closeIcon={null}
                    description={(
                        <Space wrap align="center">
                            <span>
                                {t(
                                    'flywheel.backfillPendingBanner',
                                    null,
                                    '检测到存量已裁决漏洞尚未沉淀至数据飞轮，可一键回填历史漏洞经验、工具战术路由画像与知识/Skill 效用归因。'
                                )}
                            </span>
                            <Button size="small" theme="solid" type="primary" icon={<IconSync />} onClick={() => setBackfillOpen(true)}>
                                {t('flywheel.backfillNowBtn', null, '立即激活存量沉淀')}
                            </Button>
                        </Space>
                    )}
                />
            )}
            <StatGrid metrics={metrics} columns={4} />

            <Tabs type="line" activeKey={activeTab} onChange={setActiveTab}>
                <Tabs.TabPane tab={t('flywheel.tabOverview', null, '增益总览')} itemKey="overview">
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 16, marginTop: 12 }}>
                        <SectionCard
                            title={t('flywheel.trendTitle', null, '周期研判准确率与单果 Token 效率趋势')}
                            description={t('flywheel.trendDesc', null, '跟踪已裁决漏洞中真阳性占比（Precision）及单个确认发现的平均模型 Token 开销变化。')}
                        >
                            <DataTable
                                rowKey="period"
                                pagination={false}
                                size="small"
                                scroll={{ x: 730 }}
                                dataSource={Array.isArray(ov.trends) ? ov.trends : []}
                                emptyText={t('flywheel.noTrendsYet', null, '暂无已裁决漏洞周期统计，在漏洞管理中确认漏洞或判误报后自动生成趋势')}
                                columns={[
                                    { title: t('flywheel.colPeriod', null, '周期'), dataIndex: 'period', width: 130 },
                                    { title: t('flywheel.confirmed', null, '确认漏洞数'), dataIndex: 'confirmed_count', width: 120 },
                                    { title: t('flywheel.falsePositive', null, '误报排除数'), dataIndex: 'false_positive_count', width: 120 },
                                    {
                                        title: t('flywheel.colPrecision', null, '真阳性准确率'),
                                        dataIndex: 'precision_rate',
                                        render: v => (
                                            <span className="flywheel-trend-bar">
                                                <span className="flywheel-bar-track">
                                                    <span className="flywheel-bar-fill" style={{ width: `${Math.min(100, Math.round((v || 0) * 100))}%` }} />
                                                </span>
                                                <strong>{pct(v)}</strong>
                                            </span>
                                        )
                                    },
                                    {
                                        title: t('flywheel.colAvgTokens', null, '单确认漏洞均 Token'),
                                        dataIndex: 'avg_tokens_per_finding',
                                        width: 180,
                                        render: v => (v > 0 ? formatNumber(v) : '—')
                                    }
                                ]}
                            />
                        </SectionCard>

                        <div className="flywheel-two-col">
                            <SectionCard
                                title={t('flywheel.topContributors', null, '高贡献实战知识 / Skill / 经验榜')}
                                description={t('flywheel.topContributorsDesc', null, '关联会话多次产出已确认漏洞的条目将在知识检索重排中获得有界提权。')}
                            >
                                <DataTable
                                    rowKey={r => `${r.item_kind}:${r.item_id}`}
                                    pagination={false}
                                    size="small"
                                    scroll={{ x: metricScrollX }}
                                    dataSource={Array.isArray(ov.top_items) ? ov.top_items : []}
                                    columns={metricColumns}
                                />
                            </SectionCard>

                            <SectionCard
                                title={t('flywheel.lowUtilityTitle', null, '高误报 / 低效待治理条目')}
                                description={t('flywheel.lowUtilityDesc', null, '关联会话频繁产生误报或被标记误导的条目，建议修订内容或点击「降权」折叠。')}
                            >
                                <DataTable
                                    rowKey={r => `${r.item_kind}:${r.item_id}`}
                                    pagination={false}
                                    size="small"
                                    scroll={{ x: metricScrollX }}
                                    dataSource={Array.isArray(ov.review_items) ? ov.review_items : []}
                                    emptyText={t('flywheel.noLowUtility', null, '当前无高误报预警条目')}
                                    columns={metricColumns}
                                />
                            </SectionCard>
                        </div>
                    </div>
                </Tabs.TabPane>

                <Tabs.TabPane
                    tab={`${t('flywheel.tabCandidates', null, '经验与技能审核池')}${ov.draft_candidates ? ` (${ov.draft_candidates})` : ''}`}
                    itemKey="candidates"
                >
                    <div style={{ marginTop: 12 }}>
                        <ErrorBanner error={candidates.error} onRetry={candidates.reload} />
                        <SectionCard
                            title={t('flywheel.candidatesTitle', null, '脱敏候选池（Knowledge 卡片 & Agent SKILL.md）')}
                            description={t('flywheel.candidatesDesc', null, '所有跨项目经验均经过源项目资产/凭据字典擦除与 CSAI_DATA 包络逃逸中和，人工确认后一键发布并支持版本回滚。')}
                        >
                            <DataTable
                                rowKey="id"
                                loading={candidates.loading}
                                scroll={{ x: 1060 }}
                                dataSource={Array.isArray(candidates.data?.items) ? candidates.data.items : []}
                                onRefresh={candidates.reload}
                                pagination={{
                                    currentPage: candPage,
                                    pageSize: candPageSize,
                                    total: Number(candidates.data?.total || 0),
                                    onChange: (p, ps) => { setCandPage(p); setCandPageSize(ps); }
                                }}
                                toolbar={(
                                    <Space wrap>
                                        <Select
                                            value={candStatus}
                                            onChange={v => { setCandStatus(v); setCandPage(1); }}
                                            style={{ width: 150 }}
                                            optionList={[
                                                { value: '', label: t('flywheel.allStatuses', null, '全部状态') },
                                                { value: 'draft', label: t('flywheel.statusDraft', null, '待审核草稿') },
                                                { value: 'published', label: t('flywheel.statusPublished', null, '已入全局库') },
                                                { value: 'rejected', label: t('flywheel.statusRejected', null, '已驳回') },
                                                { value: 'rolled_back', label: t('flywheel.statusRolledBack', null, '已回滚') }
                                            ]}
                                        />
                                        <Select
                                            value={candKind}
                                            onChange={v => { setCandKind(v); setCandPage(1); }}
                                            style={{ width: 150 }}
                                            optionList={[
                                                { value: '', label: t('flywheel.allKinds', null, '全部形态') },
                                                { value: 'knowledge', label: t('flywheel.kindKnowledge', null, '知识库卡片') },
                                                { value: 'skill', label: 'Agent SKILL.md' }
                                            ]}
                                        />
                                        <Input
                                            prefix={<IconSearch />}
                                            showClear
                                            value={candSearch}
                                            onChange={v => { setCandSearch(v); setCandPage(1); }}
                                            placeholder={t('flywheel.searchCandidates', null, '搜索标题、分类或正文…')}
                                            style={{ width: 240 }}
                                        />
                                    </Space>
                                )}
                                columns={candidateColumns}
                            />
                        </SectionCard>
                    </div>
                </Tabs.TabPane>

                <Tabs.TabPane tab={t('flywheel.tabRouting', null, '工具战术路由')} itemKey="routing">
                    <div style={{ marginTop: 12 }}>
                        <ErrorBanner error={routing.error} onRetry={routing.reload} />
                        <SectionCard
                            title={t('flywheel.routingTitle', null, '技术栈 / WAF 指纹 × 工具真实产出矩阵')}
                            description={t('flywheel.routingDesc', null, '自动识别目标环境指纹（零域名/IP 记录），统计哪些工具真正产出事实/漏洞回执、哪些频繁撞 WAF 或超时，并动态注入全执行入口与深度测评规划器。')}
                        >
                            <DataTable
                                rowKey={r => `${r.tech_fingerprint}::${r.tool_name}`}
                                loading={routing.loading}
                                scroll={{ x: routingScrollX }}
                                dataSource={Array.isArray(routing.data?.items) ? routing.data.items : []}
                                onRefresh={routing.reload}
                                toolbar={(
                                    <Input
                                        prefix={<IconSearch />}
                                        showClear
                                        value={fpFilter}
                                        onChange={setFpFilter}
                                        placeholder={t('flywheel.filterFingerprint', null, '按指纹筛选（如 waf:cloudflare / framework:spring）')}
                                        style={{ width: 320 }}
                                    />
                                )}
                                columns={routingColumns}
                            />
                        </SectionCard>
                    </div>
                </Tabs.TabPane>

                <Tabs.TabPane tab={t('flywheel.tabDatasetsEval', null, '轨迹数据集与离线评测')} itemKey="eval">
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 16, marginTop: 12 }}>
                        <SectionCard
                            title={t('flywheel.datasetBuilderTitle', null, 'Pi 原生轨迹蒸馏与 SFT / DPO 数据集导出')}
                            description={t('flywheel.datasetBuilderDesc', null, '融合 Pi 1.10 session.jsonl 有效主干分支与工具回执，自动剪除死胡同并执行零残留脱敏，导出可直接用于 MLX-LM / LLaMA-Factory 微调的标准 JSONL。')}
                        >
                            <Space wrap align="center" style={{ marginBottom: 12 }}>
                                <Select
                                    value={dsKind}
                                    onChange={v => { setDsKind(v); setDsPreview(null); }}
                                    style={{ width: 240 }}
                                    optionList={[
                                        { value: 'sft', label: t('flywheel.dsKindSFT', null, 'SFT 黄金工具调用轨迹（已确认漏洞）') },
                                        { value: 'dpo', label: t('flywheel.dsKindDPO', null, 'DPO 偏好纠偏对（五维反证 / HITL / Steer）') }
                                    ]}
                                />
                                {dsKind === 'sft' && (
                                    <Select
                                        value={dsFormat}
                                        onChange={v => { setDsFormat(v); setDsPreview(null); }}
                                        style={{ width: 210 }}
                                        optionList={[
                                            { value: 'openai_jsonl', label: 'OpenAI Tool-Calling JSONL' },
                                            { value: 'sharegpt_jsonl', label: 'ShareGPT / Hermes JSONL' }
                                        ]}
                                    />
                                )}
                                {dsKind === 'sft' && (
                                    <Checkbox checked={dsPrune} onChange={e => setDsPrune(e.target.checked)}>
                                        {t('flywheel.pruneDeadEnds', null, '自动剪除报错/超时无效分支')}
                                    </Checkbox>
                                )}
                                <Button loading={dsBusy} onClick={handlePreviewDataset}>
                                    {t('flywheel.previewDataset', null, '预览脱敏样本')}
                                </Button>
                                {canWrite && (
                                    <Button theme="solid" type="primary" icon={<IconDownload />} loading={dsBusy} onClick={handleExportDataset}>
                                        {t('flywheel.exportJSONL', null, '导出脱敏 JSONL')}
                                    </Button>
                                )}
                            </Space>

                            {dsPreview && (
                                <div>
                                    <Banner
                                        type="info"
                                        bordered
                                        closeIcon={null}
                                        description={t(
                                            'flywheel.previewSummaryBanner',
                                            { count: dsPreview.record_count || 0, redacted: dsPreview.redacted_tokens || 0 },
                                            '可导出脱敏样本数: {{count}} · 累计擦除敏感标识/凭据: {{redacted}}'
                                        )}
                                    />
                                    {Array.isArray(dsPreview.sample_lines) && dsPreview.sample_lines.length > 0 && (
                                        <pre className="flywheel-sample-pre">{dsPreview.sample_lines.join('\n\n')}</pre>
                                    )}
                                </div>
                            )}
                        </SectionCard>

                        <div className="flywheel-two-col">
                            <SectionCard
                                title={t('flywheel.evalCasesTitle', null, '零网络离线回归基准库（Mock Tool Fixtures）')}
                                description={t('flywheel.evalCasesDesc', null, '可在「漏洞管理 → 漏洞详情」中将已核实真阳性或误报案例一键沉淀至此，回放时绝不向原目标发包。')}
                            >
                                <DataTable
                                    rowKey="id"
                                    size="small"
                                    scroll={{ x: canWrite ? 480 : 410 }}
                                    loading={evalCases.loading}
                                    dataSource={Array.isArray(evalCases.data?.items) ? evalCases.data.items : []}
                                    onRefresh={evalCases.reload}
                                    columns={[
                                        {
                                            title: t('flywheel.colTitle', null, '用例标题'),
                                            dataIndex: 'title',
                                            render: (val, rec) => {
                                                const cp = safeParseJSON(rec.ladder_checkpoints_json, null);
                                                return (
                                                    <Space spacing={6}>
                                                        <span>{val}</span>
                                                        {cp?.source_tier_reached ? (
                                                            <Tag size="small" color="cyan">{cp.source_tier_reached}</Tag>
                                                        ) : null}
                                                    </Space>
                                                );
                                            }
                                        },
                                        { title: t('flywheel.colCategory', null, '分类'), dataIndex: 'vulnerability_type', width: 125 },
                                        {
                                            title: t('flywheel.colExpected', null, '标准答案'),
                                            dataIndex: 'expected_verdict',
                                            width: 110,
                                            render: v => (
                                                <Tag size="small" color={v === 'confirmed' ? 'green' : 'amber'}>
                                                    {v === 'confirmed' ? t('flywheel.truePositive', null, '真阳性') : t('flywheel.falsePositiveCase', null, '误报样本')}
                                                </Tag>
                                            )
                                        },
                                        ...(canWrite ? [{
                                            title: t('common.actions', null, '操作'),
                                            key: 'actions',
                                            width: 70,
                                            render: (_, r) => (
                                                <Button size="small" type="danger" theme="borderless" icon={<IconDelete />} onClick={() => handleDeleteEvalCase(r)} />
                                            )
                                        }] : [])
                                    ]}
                                />
                            </SectionCard>

                            <SectionCard
                                title={t('flywheel.evalRunnerTitle', null, '模型通道 & 飞轮开关 A/B 回归评测评分卡')}
                                description={t('flywheel.evalRunnerDesc', null, '量化对比不同模型（如本地 MLX 模型 vs 云端模型）或开启/关闭飞轮上下文时的召回率、误报拦截率与 Token 成本。')}
                            >
                                {canWrite && (
                                    <Space wrap align="center" style={{ marginBottom: 12 }}>
                                        <Input
                                            value={evalRunName}
                                            onChange={setEvalRunName}
                                            placeholder={t('flywheel.evalNamePlaceholder', null, '评测批次名称（可选）')}
                                            style={{ width: 180 }}
                                        />
                                        <Select
                                            value={evalChannelId}
                                            onChange={setEvalChannelId}
                                            optionList={channelOptions}
                                            style={{ width: 200 }}
                                        />
                                        <Space spacing={6}>
                                            <Switch checked={evalFlywheelOn} onChange={setEvalFlywheelOn} size="small" />
                                            <Text size="small">{evalFlywheelOn ? t('flywheel.withFlywheel', null, '注入飞轮经验') : t('flywheel.withoutFlywheel', null, '裸模型基线')}</Text>
                                        </Space>
                                        <Button
                                            theme="solid"
                                            type="primary"
                                            icon={<IconPlay />}
                                            loading={evalRunning}
                                            disabled={!Array.isArray(evalCases.data?.items) || evalCases.data.items.length === 0}
                                            onClick={handleRunEvaluation}
                                        >
                                            {t('flywheel.runEval', null, '启动回放评测')}
                                        </Button>
                                    </Space>
                                )}

                                <DataTable
                                    rowKey="id"
                                    size="small"
                                    scroll={{ x: 480 }}
                                    loading={evalRuns.loading}
                                    dataSource={Array.isArray(evalRuns.data?.items) ? evalRuns.data.items : []}
                                    onRefresh={evalRuns.reload}
                                    columns={[
                                        {
                                            title: t('flywheel.colRunName', null, '评测批次'),
                                            dataIndex: 'name',
                                            render: (v, r) => (
                                                <Space spacing={6}>
                                                    <a onClick={() => setSelectedEvalRun(r)} style={{ cursor: 'pointer', fontWeight: 600 }}>{v}</a>
                                                    <Tag size="small" color={r.flywheel_enabled ? 'green' : 'grey'}>
                                                        {r.flywheel_enabled ? 'Flywheel ON' : 'OFF'}
                                                    </Tag>
                                                </Space>
                                            )
                                        },
                                        {
                                            title: t('flywheel.colRecall', null, '真阳召回'),
                                            dataIndex: 'recall_rate',
                                            width: 90,
                                            render: v => <strong>{pct(v)}</strong>
                                        },
                                        {
                                            title: t('flywheel.colFPReject', null, '误报拦截'),
                                            dataIndex: 'fp_rejection_rate',
                                            width: 90,
                                            render: v => <strong>{pct(v)}</strong>
                                        },
                                        {
                                            title: t('flywheel.colCapabilityScore'),
                                            dataIndex: 'avg_capability_score',
                                            width: 95,
                                            render: v => <strong>{`${Number(v || 0).toFixed(1)}`}</strong>
                                        },
                                        {
                                            title: 'Avg Token',
                                            dataIndex: 'avg_tokens',
                                            width: 95,
                                            render: v => formatNumber(Math.round(v || 0))
                                        }
                                    ]}
                                />
                            </SectionCard>
                        </div>
                    </div>
                </Tabs.TabPane>
            </Tabs>

            {/* Candidate Review & Deterministic Redaction Diff Drawer */}
            <Drawer
                visible={Boolean(selectedCand)}
                width={860}
                title={selectedCand ? `${t('flywheel.reviewDrawerTitle', null, '飞轮候选审核与脱敏核验')} · ${selectedCand.title}` : ''}
                onCancel={() => { if (!candBusy) { setSelectedCand(null); setSelectedRev(null); } }}
                footer={(
                    <Space wrap>
                        <Button onClick={() => { setSelectedCand(null); setSelectedRev(null); }} disabled={candBusy}>
                            {t('common.close', null, '关闭')}
                        </Button>
                        {selectedCand?.status === 'published' && (selectedRev || selectedCand?.published_revision_id) && (canPublishKB || canPublishSkill) && (
                            <Button type="warning" icon={<IconUndo />} loading={candBusy} onClick={handleRollbackRevision}>
                                {t('flywheel.rollbackBtn', null, '一键回滚该版本')}
                            </Button>
                        )}
                        {selectedCand?.status !== 'published' && canWrite && (
                            <>
                                <Button type="danger" loading={candBusy} onClick={handleRejectCandidate}>
                                    {t('flywheel.rejectBtn', null, '驳回')}
                                </Button>
                                <Button loading={candBusy} onClick={handleSaveCandidateDraft}>
                                    {t('flywheel.saveAndRescan', null, '保存并重跑脱敏校验')}
                                </Button>
                            </>
                        )}
                        {canPublishSelected && (
                            <Button theme="solid" type="primary" icon={<IconCheckCircleStroked />} loading={candBusy} onClick={handlePublishCandidate}>
                                {selectedCand?.target_kind === 'skill'
                                    ? t('flywheel.publishToSkill', null, '发布至全局 Skills')
                                    : t('flywheel.publishToKB', null, '发布至全局知识库（增量索引）')}
                            </Button>
                        )}
                    </Space>
                )}
            >
                {selectedCand && editDraft && (
                    <div>
                        <div className="flywheel-redaction-box">
                            <Space wrap style={{ marginBottom: 8 }}>
                                {selectedCand.redaction_passed
                                    ? <Tag color="green">{t('flywheel.redactionGatePassed', null, '确定性脱敏门禁通过（零源项目特征残留）')}</Tag>
                                    : <Tag color="red">{t('flywheel.redactionGateFailed', null, '脱敏门禁拦截：检测到疑似残留标识，请修改正文后重跑校验')}</Tag>}
                                <Text type="tertiary" size="small">
                                    {t(
                                        'flywheel.redactionStatsLine',
                                        {
                                            targets: redactionReport.replaced_targets || 0,
                                            secrets: redactionReport.replaced_secrets || 0,
                                            ips: redactionReport.replaced_ips_domains || 0
                                        },
                                        '替换目标域名/资产: {{targets}} · 擦除凭据/Token: {{secrets}} · 归一化 IP/URL: {{ips}}'
                                    )}
                                </Text>
                            </Space>
                            {Array.isArray(redactionReport.warnings) && redactionReport.warnings.length > 0 && (
                                <Banner type="warning" bordered closeIcon={null} description={redactionReport.warnings.join(' · ')} />
                            )}
                            {redactionReport.sample_replacements && Object.keys(redactionReport.sample_replacements).length > 0 && (
                                <KeyValueList
                                    items={Object.entries(redactionReport.sample_replacements).slice(0, 6).map(([k, v]) => ({
                                        label: `${t('flywheel.redactedKeyPrefix', null, '已擦除')} ${k}`,
                                        value: <code>{String(v)}</code>
                                    }))}
                                />
                            )}
                        </div>

                        <div className="flywheel-form-grid">
                            <div className="flywheel-field">
                                <span className="flywheel-field-label">{t('flywheel.colCategory', null, '知识分类 / 风险域')}</span>
                                <Input
                                    value={editDraft.category}
                                    disabled={selectedCand.status === 'published'}
                                    onChange={v => setEditDraft(prev => ({ ...prev, category: v }))}
                                />
                            </div>
                            <div className="flywheel-field">
                                <span className="flywheel-field-label">Skill Slug (`fw-*`)</span>
                                <Input
                                    value={editDraft.slug}
                                    disabled={selectedCand.status === 'published'}
                                    onChange={v => setEditDraft(prev => ({ ...prev, slug: v }))}
                                />
                            </div>
                            <div className="flywheel-field flywheel-field-full">
                                <span className="flywheel-field-label">{t('flywheel.colTitle', null, '标题')}</span>
                                <Input
                                    value={editDraft.title}
                                    disabled={selectedCand.status === 'published'}
                                    onChange={v => setEditDraft(prev => ({ ...prev, title: v }))}
                                />
                            </div>
                            <div className="flywheel-field flywheel-field-full">
                                <span className="flywheel-field-label">{t('flywheel.summaryLabel', null, '一句话方法论摘要')}</span>
                                <Input
                                    value={editDraft.summary}
                                    disabled={selectedCand.status === 'published'}
                                    onChange={v => setEditDraft(prev => ({ ...prev, summary: v }))}
                                />
                            </div>
                        </div>

                        <div className="flywheel-preview-split">
                            <div>
                                <div className="flywheel-field-label" style={{ marginBottom: 6 }}>
                                    {t('flywheel.markdownSource', null, '脱敏 Markdown / SKILL.md 源码')}
                                </div>
                                <TextArea
                                    rows={18}
                                    value={editDraft.sanitized_content}
                                    disabled={selectedCand.status === 'published'}
                                    onChange={v => setEditDraft(prev => ({ ...prev, sanitized_content: v }))}
                                />
                            </div>
                            <div>
                                <div className="flywheel-field-label" style={{ marginBottom: 6 }}>
                                    {t('flywheel.markdownPreview', null, '渲染预览')}
                                </div>
                                <div className="flywheel-preview-pane">
                                    <MarkdownView content={editDraft.sanitized_content} />
                                </div>
                            </div>
                        </div>
                    </div>
                )}
            </Drawer>

            {/* Tactical Routing Override Drawer */}
            <Drawer
                visible={Boolean(routingEditor)}
                width={520}
                title={t('flywheel.routingDrawerTitle', null, '调整工具战术路由策略')}
                onCancel={() => { if (!routingSaving) setRoutingEditor(null); }}
                onOk={handleSaveRoutingOverride}
                confirmLoading={routingSaving}
            >
                {routingEditor && (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
                        <KeyValueList
                            items={[
                                { label: t('flywheel.colFingerprint', null, '技术栈 / WAF 指纹'), value: <Tag color="cyan">{routingEditor.tech_fingerprint}</Tag> },
                                { label: t('flywheel.colTool', null, '工具名称'), value: <code>{routingEditor.tool_name}</code> },
                                { label: t('flywheel.colProductiveRate', null, '历史有效产出率'), value: `${pct(routingEditor.productive_rate)} (${routingEditor.productive_calls}/${routingEditor.total_calls})` }
                            ]}
                        />
                        <Checkbox
                            checked={Boolean(routingEditor.disabled)}
                            onChange={e => setRoutingEditor(prev => ({ ...prev, disabled: e.target.checked }))}
                        >
                            {t('flywheel.disableRoutingInjection', null, '屏蔽该条指纹×工具的战术路由注入')}
                        </Checkbox>
                        <div className="flywheel-field">
                            <span className="flywheel-field-label">{t('flywheel.customRoutingHint', null, '自定义战术建议（留空使用系统遥测自动文案）')}</span>
                            <TextArea
                                rows={4}
                                value={routingEditor.custom_hint || ''}
                                placeholder={t('flywheel.customRoutingPlaceholder', null, '例如：遇到 Cloudflare 403 时优先改用低速单并发 -rate 2 并附加项目已认证 Header')}
                                onChange={v => setRoutingEditor(prev => ({ ...prev, custom_hint: v }))}
                            />
                        </div>
                    </div>
                )}
            </Drawer>

            {/* Offline Eval Run Details Drawer */}
            <Drawer
                visible={Boolean(selectedEvalRun)}
                width={760}
                title={selectedEvalRun ? `${t('flywheel.evalDetailTitle', null, '离线评测明细')} · ${selectedEvalRun.name}` : ''}
                onCancel={() => setSelectedEvalRun(null)}
            >
                {selectedEvalRun && (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
                        <KeyValueList
                            items={[
                                {
                                    label: t('flywheel.evalModeLabel', null, '模式'),
                                    value: selectedEvalRun.flywheel_enabled
                                        ? t('flywheel.withFlywheel', null, '注入飞轮经验')
                                        : t('flywheel.withoutFlywheel', null, '裸模型基线')
                                },
                                {
                                    label: t('flywheel.colRecall', null, '真阳召回'),
                                    value: `${pct(selectedEvalRun.recall_rate)} (TP=${selectedEvalRun.tp_count}, FN=${selectedEvalRun.fn_count})`
                                },
                                {
                                    label: t('flywheel.colFPReject', null, '误报拦截'),
                                    value: `${pct(selectedEvalRun.fp_rejection_rate)} (TN=${selectedEvalRun.tn_count}, FP=${selectedEvalRun.fp_count})`
                                },
                                {
                                    label: t('flywheel.avgTurnsTokens', null, '平均轮次 / 平均 Token'),
                                    value: `${selectedEvalRun.avg_turns} / ${formatNumber(Math.round(selectedEvalRun.avg_tokens || 0))} Tokens`
                                },
                                {
                                    label: t('flywheel.colCapabilityScore'),
                                    value: `${Number(selectedEvalRun.avg_capability_score || 0).toFixed(1)} / 100`
                                },
                                {
                                    label: t('flywheel.tierDistribution'),
                                    value: (() => {
                                        const dist = safeParseJSON(selectedEvalRun.tier_distribution_json, {});
                                        return (
                                            <Space spacing={6} wrap>
                                                {['T1', 'T2', 'T3', 'T4', 'T5', 'T0'].map(tier => (
                                                    <Tag key={tier} size="small" color={Number(dist?.[tier]) > 0 ? 'cyan' : 'grey'}>
                                                        {`${tier}: ${Number(dist?.[tier] || 0)}`}
                                                    </Tag>
                                                ))}
                                            </Space>
                                        );
                                    })()
                                }
                            ]}
                        />
                        <DataTable
                            rowKey="case_id"
                            size="small"
                            pagination={false}
                            scroll={{ x: 640 }}
                            dataSource={Array.isArray(selectedRunDetails) ? selectedRunDetails : []}
                            columns={[
                                { title: t('flywheel.colTitle', null, '用例'), dataIndex: 'title' },
                                {
                                    title: t('flywheel.colTierReached'),
                                    dataIndex: 'tier_reached',
                                    width: 105,
                                    render: (tier, rec) => (
                                        <Tag size="small" color={tier === 'T1' ? 'green' : tier === 'T2' ? 'cyan' : 'amber'}>
                                            {`${tier || 'T0'} (${Number(rec.capability_score || 0).toFixed(0)})`}
                                        </Tag>
                                    )
                                },
                                { title: t('flywheel.colExpected', null, '标准答案'), dataIndex: 'expected_verdict', width: 100 },
                                { title: t('flywheel.colPredicted', null, '模型判定'), dataIndex: 'predicted_verdict', width: 100 },
                                {
                                    title: t('flywheel.colMatchResult', null, '结果'),
                                    dataIndex: 'correct',
                                    width: 80,
                                    render: ok => (
                                        ok
                                            ? <Tag color="green" size="small">{t('flywheel.matchHit', null, '命中')}</Tag>
                                            : <Tag color="red" size="small">{t('flywheel.matchMiss', null, '偏差')}</Tag>
                                    )
                                },
                                { title: 'Token', dataIndex: 'tokens', width: 80 }
                            ]}
                        />
                    </div>
                )}
            </Drawer>

            {/* Historical Backfill Drawer */}
            <Drawer
                visible={backfillOpen}
                width={480}
                title={t('flywheel.backfillDrawerTitle', null, '同步历史存量至数据飞轮')}
                onCancel={() => { if (!backfillBusy) setBackfillOpen(false); }}
                onOk={handleRunBackfill}
                okText={t('flywheel.startBackfill', null, '开始同步沉淀')}
                confirmLoading={backfillBusy}
            >
                <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
                    <Text type="secondary" size="small">
                        {t(
                            'flywheel.backfillDesc',
                            null,
                            '幂等扫描历史已确认/已判误报漏洞、对话与深度测评工具执行回执、知识检索日志及 Skill/项目经验曝光记录，自动补齐候选经验池、工具战术路由画像与效用归因榜。已发布或已人工审阅的条目不会被覆盖。'
                        )}
                    </Text>
                    <Checkbox
                        checked={backfillUseLLM}
                        onChange={e => setBackfillUseLLM(Boolean(e.target.checked))}
                    >
                        {t('flywheel.backfillUseLLM', null, '使用 AI 模型精炼候选经验草稿（可选）')}
                    </Checkbox>
                    {!backfillUseLLM ? (
                        <Text type="tertiary" size="small">
                            {t(
                                'flywheel.backfillZeroTokenHint',
                                null,
                                '默认关闭：采用零 Token 结构化模板 + 确定性脱敏门禁秒级生成候选草稿，不额外消耗模型额度。'
                            )}
                        </Text>
                    ) : (
                        <div className="flywheel-field">
                            <Text type="tertiary" size="small">
                                {t(
                                    'flywheel.backfillLLMHint',
                                    null,
                                    '开启后将调用下方 AI 通道对新增历史漏洞及未人工审阅的草稿进行方法论精炼，耗时随存量漏洞数增加。'
                                )}
                            </Text>
                            <Select
                                value={backfillChannelId}
                                onChange={setBackfillChannelId}
                                optionList={channelOptions}
                                style={{ width: '100%' }}
                            />
                        </div>
                    )}
                </div>
            </Drawer>
        </div>
    );
}
