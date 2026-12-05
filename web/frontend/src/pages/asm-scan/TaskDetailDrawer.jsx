import { useEffect, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
    Banner, Button, Empty, Input, Modal, Progress, Space, Spin, Tag, Typography
} from '@douyinfe/semi-ui';
import {
    IconArrowRight, IconCloudUploadStroked, IconComment, IconRefresh, IconSearch, IconShield, IconStop, IconSync
} from '@douyinfe/semi-icons';
import { useAuth } from '../../lib/auth';
import { formatDateTime } from '../../lib/format';
import { queueAgentHandoff } from '../../lib/agent-handoff';
import {
    DataTable, Drawer, JsonViewer, KeyValueList, SectionCard, SeverityTag,
    confirmAction, toastError, toastSuccess
} from '../../components/ui';
import { asmApi, providerMeta, syncStatusMeta, taskStatusMeta } from './api';

const { Text } = Typography;

function AuthenticatedScreenshot({ screenshot, onPreview }) {
    const [blobUrl, setBlobUrl] = useState('');

    useEffect(() => {
        if (!screenshot?.id) return undefined;
        let revoked = false;
        let createdUrl = '';
        asmApi.fetchScreenshotBlobUrl(screenshot.id)
            .then(url => {
                if (revoked) {
                    URL.revokeObjectURL(url);
                    return;
                }
                createdUrl = url;
                setBlobUrl(url);
            })
            .catch(() => {});
        return () => {
            revoked = true;
            if (createdUrl) URL.revokeObjectURL(createdUrl);
        };
    }, [screenshot?.id]);

    return (
        <div className="asm-screenshot-card">
            {blobUrl ? (
                <img
                    src={blobUrl}
                    alt={screenshot.label || screenshot.source_url}
                    className="asm-screenshot-thumb"
                    onClick={() => onPreview?.({ url: blobUrl, title: screenshot.label || screenshot.source_url })}
                />
            ) : (
                <div className="asm-screenshot-thumb" style={{ display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                    <Spin size="small" />
                </div>
            )}
            <div className="asm-screenshot-meta">
                <Text size="small" strong>{screenshot.label || screenshot.source_url}</Text>
            </div>
        </div>
    );
}

function summarizeResultItem(assetType, row) {
    const primary = row.site || row.vuln_url || row.url || row.domain || row.ip || row.host || row.name || row.cidr_ip || '—';
    const title = row.vul_name || row.vuln_name || row.title || row.service_name || row.service || row.template_id || row.cname || '';
    const extra = row.server || row.webServer || (Array.isArray(row.ips) ? row.ips.join(', ') : '') || row.port || '';
    const severity = row.severity || row.level || row.vuln_level || '';
    return { primary: String(primary), title: String(title || ''), extra: String(extra || ''), severity: String(severity || '') };
}

function rowIdentifier(row, index) {
    return String(row.hash || row._id || row.id || row.url || row.site || row.domain || row.ip || `idx-${index}`);
}

export default function TaskDetailDrawer({
    visible, taskId, projects, canManage, canImportAssets, canImportVulns,
    onClose, onOpenImportAssets, onOpenImportVulns, onReloadList
}) {
    const navigate = useNavigate();
    const { hasPermission } = useAuth();
    const canHandoffAgent = hasPermission('chat:write') && hasPermission('agent:execute');
    const canReadAssets = hasPermission('asset:read');
    const canReadVulns = hasPermission('vulnerability:read');
    const canAssess = hasPermission('assessments:write');

    const [task, setTask] = useState(null);
    const [loadingTask, setLoadingTask] = useState(false);
    const [activeType, setActiveType] = useState('site');
    const [query, setQuery] = useState('');
    const [appliedQuery, setAppliedQuery] = useState('');
    const [page, setPage] = useState(1);
    const [resultsData, setResultsData] = useState(null);
    const [loadingResults, setLoadingResults] = useState(false);
    const [selectedKeys, setSelectedKeys] = useState([]);
    const [detailItem, setDetailItem] = useState(null);
    const [previewImage, setPreviewImage] = useState(null);
    const [syncingAction, setSyncingAction] = useState('');

    const loadTask = async id => {
        if (!id) return;
        setLoadingTask(true);
        try {
            const detail = await asmApi.getTask(id);
            setTask(detail);
            const types = Array.isArray(detail?.result_types) ? detail.result_types : [];
            if (types.length > 0 && !types.some(t => t.id === activeType)) {
                const def = types.find(t => t.default) || types[0];
                setActiveType(def.id);
            }
        } catch (err) {
            toastError(err, '读取 ASM 任务详情失败');
        } finally {
            setLoadingTask(false);
        }
    };

    const loadResults = async (id, rType, q, p) => {
        if (!id || !rType) return;
        setLoadingResults(true);
        try {
            const res = await asmApi.listTaskResults(id, { asset_type: rType, query: q, page: p, page_size: 20 });
            setResultsData(res);
        } catch (err) {
            toastError(err, '读取本地化扫描结果失败');
        } finally {
            setLoadingResults(false);
        }
    };

    useEffect(() => {
        if (!visible || !taskId) return;
        setSelectedKeys([]);
        setDetailItem(null);
        setQuery('');
        setAppliedQuery('');
        setPage(1);
        loadTask(taskId);
    }, [visible, taskId]);

    useEffect(() => {
        if (!visible || !taskId || !activeType) return;
        loadResults(taskId, activeType, appliedQuery, page);
    }, [visible, taskId, activeType, appliedQuery, page]);

    const resultTypes = useMemo(() => {
        if (Array.isArray(resultsData?.result_types) && resultsData.result_types.length > 0) return resultsData.result_types;
        if (Array.isArray(task?.result_types)) return task.result_types;
        return [{ id: 'site', label: '站点' }];
    }, [resultsData, task]);

    const syncMap = useMemo(() => {
        const m = new Map();
        const states = resultsData?.sync?.types || task?.result_sync?.types || resultsData?.result_sync?.types || [];
        states.forEach(s => m.set(s.asset_type, s));
        return m;
    }, [task, resultsData]);

    const rawRows = useMemo(() => {
        const items = resultsData?.payload?.items || resultsData?.results?.items || resultsData?.items || [];
        return Array.isArray(items) ? items.map((row, i) => ({ ...row, _rowKey: rowIdentifier(row, i) })) : [];
    }, [resultsData]);

    const totalResults = Number(
        resultsData?.payload?.total ?? resultsData?.results?.total ?? resultsData?.total ?? rawRows.length
    );
    const screenshots = Array.isArray(resultsData?.screenshots) ? resultsData.screenshots : [];

    const projectName = useMemo(() => {
        if (!task?.project_id) return '未绑定项目';
        const matched = (Array.isArray(projects) ? projects : []).find(p => p.id === task.project_id);
        return matched?.name || task.project_id;
    }, [projects, task?.project_id]);

    const inspectRowDetail = async row => {
        setDetailItem({ title: summarizeResultItem(activeType, row).primary, payload: row, loading: true });
        try {
            const key = row.hash || row._id || row.id || '';
            if (key && activeType === 'vulnerability') {
                const full = await asmApi.getTaskResultDetail(taskId, { asset_type: activeType, key: String(key) });
                setDetailItem({ title: summarizeResultItem(activeType, row).primary, payload: full || row, loading: false });
                return;
            }
        } catch {
            // Fall back to row snapshot.
        }
        setDetailItem({ title: summarizeResultItem(activeType, row).primary, payload: row, loading: false });
    };

    const triggerSyncStatus = async () => {
        if (!task) return;
        setSyncingAction('status');
        try {
            const updated = await asmApi.syncTask(task.id);
            setTask(updated);
            onReloadList?.();
            toastSuccess('已从上游同步任务最新进度');
        } catch (err) {
            toastError(err, '同步任务状态失败');
        } finally {
            setSyncingAction('');
        }
    };

    const triggerResyncResults = async () => {
        if (!task) return;
        setSyncingAction('results');
        try {
            await asmApi.syncTaskResults(task.id);
            toastSuccess('已触发后台全量结果重同步');
            setTimeout(() => {
                loadTask(task.id);
                loadResults(task.id, activeType, appliedQuery, page);
            }, 1200);
        } catch (err) {
            toastError(err, '触发结果同步失败');
        } finally {
            setSyncingAction('');
        }
    };

    const triggerSyncScreenshots = async () => {
        if (!task) return;
        setSyncingAction('screenshots');
        try {
            await asmApi.syncTaskScreenshots(task.id);
            toastSuccess('站点截图缓存已同步');
            loadResults(task.id, activeType, appliedQuery, page);
        } catch (err) {
            toastError(err, '同步站点截图失败');
        } finally {
            setSyncingAction('');
        }
    };

    const triggerStop = () => {
        if (!task) return;
        confirmAction({
            title: `确定停止远端扫描任务「${task.name || task.target}」？`,
            content: '该操作会向上游 ASM 平台发送终止请求。',
            onOk: async () => {
                try {
                    const updated = await asmApi.stopTask(task.id);
                    setTask(updated);
                    onReloadList?.();
                    toastSuccess('任务已停止');
                } catch (err) {
                    toastError(err, '停止任务失败');
                }
            }
        });
    };

    const handoffToChat = () => {
        if (!task) return;
        const prompt = `请使用 ASM MCP 工具分析以下已完成/运行中的外部 ASM 扫描任务：
- 资源 ID: ${task.resource_id}
- 平台: ${providerMeta(task.provider).label}
- 本地任务 ID: ${task.id}
- 任务名称: ${task.name || '—'}
- 目标: ${task.target || '—'}

请先读取已本地化的关键资产与风险结果，梳理高价值攻击面，并按需整理导入项目资产库或漏洞管理。`;
        queueAgentHandoff({ prompt, autoSend: false });
        navigate('/chat');
    };

    const stMeta = taskStatusMeta(task?.status);
    const syncMeta = syncStatusMeta(task?.result_sync?.status);

    return (
        <>
            <Drawer
                title={task ? `ASM 任务详情 · ${task.name || task.target}` : 'ASM 任务详情'}
                visible={visible}
                onCancel={onClose}
                width={900}
            >
                {loadingTask && !task ? (
                    <div style={{ padding: 40, textAlign: 'center' }}><Spin size="large" /></div>
                ) : task && (
                    <div className="asm-form-stack">
                        <div className="asm-subcard">
                            <Space wrap style={{ justifyContent: 'space-between' }}>
                                <Space wrap>
                                    <Tag color={stMeta.color}>{stMeta.label}</Tag>
                                    <Tag color={syncMeta.color}>本地化：{syncMeta.label}</Tag>
                                    <Text type="tertiary" size="small" className="asm-mono">{task.id}</Text>
                                </Space>
                                <Space wrap>
                                    <Button size="small" icon={<IconRefresh />} loading={syncingAction === 'status'} onClick={triggerSyncStatus}>
                                        同步进度
                                    </Button>
                                    <Button size="small" icon={<IconSync />} loading={syncingAction === 'results'} onClick={triggerResyncResults}>
                                        重同步全量结果
                                    </Button>
                                    <Button size="small" loading={syncingAction === 'screenshots'} onClick={triggerSyncScreenshots}>
                                        缓存截图
                                    </Button>
                                    {canManage && ['running', 'submitted', 'waiting'].includes(task.status) && (
                                        <Button size="small" type="danger" icon={<IconStop />} onClick={triggerStop}>
                                            停止扫描
                                        </Button>
                                    )}
                                </Space>
                            </Space>

                            <Progress percent={Number(task.progress || 0)} showInfo aria-label="扫描进度" />

                            <KeyValueList
                                columns={2}
                                items={[
                                    { label: 'ASM 平台', value: `${providerMeta(task.provider).label} · ${task.resource_name || ''}` },
                                    { label: '所属项目', value: projectName },
                                    { label: '远程任务 ID', value: <span className="asm-mono">{task.remote_task_id || '—'}</span> },
                                    { label: '扫描目标', value: <span className="asm-mono">{task.target || '—'}</span> },
                                    {
                                        label: '本地化统计',
                                        value: `${task.result_sync?.completed_types || 0}/${task.result_sync?.total_types || 0} 类已就绪 · 共 ${task.result_sync?.item_count || 0} 条本地记录`
                                    },
                                    {
                                        label: '全局生态汇入',
                                        value: `已汇入 ${task.ingested_assets || 0} 资产 · ${task.ingested_vulns || 0} 漏洞${task.auto_ingest === false ? '（已关闭自动入库）' : '（自动入库）'}`
                                    },
                                    { label: '当前阶段', value: task.stage || '—' },
                                    { label: '最后同步时间', value: task.last_synced_at ? formatDateTime(task.last_synced_at) : '—' }
                                ]}
                            />

                            <Space wrap>
                                {canImportAssets && (
                                    <Button
                                        size="small"
                                        theme="solid"
                                        type="primary"
                                        icon={<IconCloudUploadStroked />}
                                        onClick={() => onOpenImportAssets?.(task, selectedKeys)}
                                    >
                                        {selectedKeys.length > 0 ? `将勾选 ${selectedKeys.length} 项导入资产库` : '导入统一资产库'}
                                    </Button>
                                )}
                                {canImportVulns && (
                                    <Button
                                        size="small"
                                        type="warning"
                                        theme="solid"
                                        icon={<IconShield />}
                                        onClick={() => onOpenImportVulns?.(task, selectedKeys)}
                                    >
                                        {selectedKeys.length > 0 ? `将勾选 ${selectedKeys.length} 项导入漏洞管理` : '导入漏洞管理（支持复测）'}
                                    </Button>
                                )}
                                {canReadAssets && (
                                    <Button
                                        size="small"
                                        onClick={() => {
                                            const qs = new URLSearchParams();
                                            if (task.project_id) qs.set('project_id', task.project_id);
                                            else if (task.target) qs.set('q', String(task.target).split(/[\s,]+/)[0] || '');
                                            navigate(qs.toString() ? `/asset-library?${qs}` : '/asset-library');
                                        }}
                                    >
                                        查看资产库
                                    </Button>
                                )}
                                {canReadVulns && (
                                    <Button
                                        size="small"
                                        onClick={() => {
                                            const qs = new URLSearchParams();
                                            if (task.project_id) qs.set('project_id', task.project_id);
                                            else if (task.target) qs.set('q', String(task.target).split(/[\s,]+/)[0] || '');
                                            navigate(qs.toString() ? `/vulnerabilities?${qs}` : '/vulnerabilities');
                                        }}
                                    >
                                        查看漏洞与复测
                                    </Button>
                                )}
                                {canAssess && task.project_id && (
                                    <Button
                                        size="small"
                                        icon={<IconArrowRight />}
                                        onClick={() => navigate(`/deep-assessments?create=1&project_id=${encodeURIComponent(task.project_id)}`)}
                                    >
                                        发起深度测评
                                    </Button>
                                )}
                                {canHandoffAgent && (
                                    <Button size="small" icon={<IconComment />} onClick={handoffToChat}>
                                        交给 Agent 对话分析
                                    </Button>
                                )}
                            </Space>
                        </div>

                        {task.last_error && (
                            <Banner type="warning" bordered closeIcon={null} description={`最近提示：${task.last_error}`} />
                        )}

                        <SectionCard title="分类结果浏览（本地 SQLite 快照分页）">
                            <div className="asm-type-pills">
                                {resultTypes.map(rt => {
                                    const state = syncMap.get(rt.id);
                                    const count = state?.item_count ?? '';
                                    const isCurrent = activeType === rt.id;
                                    return (
                                        <Button
                                            key={rt.id}
                                            size="small"
                                            theme={isCurrent ? 'solid' : 'light'}
                                            type={isCurrent ? 'primary' : 'tertiary'}
                                            onClick={() => { setActiveType(rt.id); setPage(1); setSelectedKeys([]); setDetailItem(null); }}
                                        >
                                            {rt.label}{count !== '' ? ` (${count})` : ''}
                                        </Button>
                                    );
                                })}
                            </div>

                            <DataTable
                                size="small"
                                loading={loadingResults}
                                dataSource={rawRows}
                                rowKey="_rowKey"
                                rowSelection={{
                                    selectedRowKeys: selectedKeys,
                                    onChange: keys => setSelectedKeys(keys)
                                }}
                                onRefresh={() => loadResults(taskId, activeType, appliedQuery, page)}
                                pagination={{
                                    currentPage: page,
                                    pageSize: 20,
                                    total: totalResults,
                                    onPageChange: next => setPage(next)
                                }}
                                toolbar={(
                                    <div className="asm-filter-bar">
                                        <Input
                                            prefix={<IconSearch />}
                                            value={query}
                                            onChange={setQuery}
                                            onEnterPress={() => { setAppliedQuery(query.trim()); setPage(1); }}
                                            placeholder="在本地快照中搜索 URL / 域名 / IP / 指纹 / 漏洞名"
                                            style={{ width: 320 }}
                                            showClear
                                        />
                                        <Button size="small" onClick={() => { setAppliedQuery(query.trim()); setPage(1); }}>查询</Button>
                                    </div>
                                )}
                                columns={[
                                    {
                                        title: '目标 / 主标识',
                                        key: 'primary',
                                        render: (_, row) => {
                                            const s = summarizeResultItem(activeType, row);
                                            return (
                                                <div className="asm-result-summary">
                                                    <Text strong className="asm-mono">{s.primary}</Text>
                                                    {s.title && <Text type="secondary" size="small">{s.title}</Text>}
                                                </div>
                                            );
                                        }
                                    },
                                    {
                                        title: '属性 / 等级',
                                        key: 'meta',
                                        width: 220,
                                        render: (_, row) => {
                                            const s = summarizeResultItem(activeType, row);
                                            return (
                                                <Space wrap spacing={4}>
                                                    {s.severity && <SeverityTag severity={s.severity.toLowerCase()} />}
                                                    {row.status_code && <Tag size="small" color="cyan">HTTP {row.status_code}</Tag>}
                                                    {s.extra && <Text type="tertiary" size="small">{s.extra}</Text>}
                                                </Space>
                                            );
                                        }
                                    },
                                    {
                                        title: '详情',
                                        key: 'inspect',
                                        width: 90,
                                        render: (_, row) => (
                                            <Button size="small" onClick={() => inspectRowDetail(row)}>展开</Button>
                                        )
                                    }
                                ]}
                            />
                        </SectionCard>

                        {detailItem && (
                            <JsonViewer title={`记录详情 · ${detailItem.title}`} value={detailItem.payload} />
                        )}

                        {screenshots.length > 0 && (
                            <SectionCard title={`已缓存站点截图 (${screenshots.length})`}>
                                <div className="asm-screenshot-grid">
                                    {screenshots.map(sc => (
                                        <AuthenticatedScreenshot
                                            key={sc.id}
                                            screenshot={sc}
                                            onPreview={img => setPreviewImage(img)}
                                        />
                                    ))}
                                </div>
                            </SectionCard>
                        )}
                        {activeType === 'screenshot' && screenshots.length === 0 && !loadingResults && (
                            <Empty description="当前任务暂无已缓存截图，可点击上方「缓存截图」拉取" />
                        )}

                        {task.execution_profile && (
                            <JsonViewer title="任务生效执行配置 (Execution Profile)" value={task.execution_profile} collapsed />
                        )}
                    </div>
                )}
            </Drawer>

            <Modal
                title={previewImage?.title || '站点截图预览'}
                visible={Boolean(previewImage)}
                onCancel={() => setPreviewImage(null)}
                footer={null}
                width={920}
            >
                {previewImage?.url && (
                    <img src={previewImage.url} alt={previewImage.title} style={{ width: '100%', borderRadius: 6 }} />
                )}
            </Modal>
        </>
    );
}
