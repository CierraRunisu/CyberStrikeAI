import { useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Button, Input, Progress, Select, Space, Tag, Typography } from '@douyinfe/semi-ui';
import {
    IconArrowRight, IconCloudUploadStroked, IconPlus, IconSearch, IconShield, IconStop, IconSync
} from '@douyinfe/semi-icons';
import { useAuth } from '../../lib/auth';
import { formatDateTime } from '../../lib/format';
import { DataTable, ErrorBanner, SectionCard, confirmAction, toastError, toastSuccess } from '../../components/ui';
import { asmApi, providerMeta, syncStatusMeta, taskStatusMeta } from './api';

const { Text } = Typography;

const PROVIDER_FILTER_OPTIONS = [
    { value: '', label: '全部平台' },
    { value: 'arl', label: 'ARL / 灯塔' },
    { value: 'xingrin', label: 'XingRin / 星环' },
    { value: 'scopesentry', label: 'ScopeSentry' }
];

const STATUS_FILTER_OPTIONS = [
    { value: '', label: '全部任务状态' },
    { value: 'running', label: '扫描中' },
    { value: 'submitted', label: '已提交' },
    { value: 'completed', label: '已完成' },
    { value: 'scheduled', label: '定时定义' },
    { value: 'stopped', label: '已停止' },
    { value: 'failed', label: '失败' }
];

export default function TasksTab({
    tasksRes, filters, setFilters, resources, projects,
    canManage, canImportAssets, canImportVulns,
    onOpenCreate, onOpenAddResource, onSelectTask, onOpenImportAssets, onOpenImportVulns
}) {
    const navigate = useNavigate();
    const { hasPermission } = useAuth();
    const canAssess = hasPermission('assessments:write');
    const [queryDraft, setQueryDraft] = useState(filters.query || '');
    const [syncingId, setSyncingId] = useState('');

    const items = Array.isArray(tasksRes.data?.tasks)
        ? tasksRes.data.tasks
        : (Array.isArray(tasksRes.data?.items) ? tasksRes.data.items : []);
    const total = Number(tasksRes.data?.total || 0);
    const resourceOptions = [
        { value: '', label: '全部 ASM 资源' },
        ...(Array.isArray(resources) ? resources.map(r => ({ value: r.id, label: r.name })) : [])
    ];
    const projectMap = useMemo(() => {
        const m = new Map();
        (Array.isArray(projects) ? projects : []).forEach(p => { if (p?.id) m.set(p.id, p.name || p.id); });
        return m;
    }, [projects]);
    const projectOptions = useMemo(() => [
        { value: '', label: '全部项目' },
        ...(Array.isArray(projects) ? projects.map(p => ({ value: p.id, label: p.name || p.id })) : [])
    ], [projects]);

    const quickSync = async item => {
        setSyncingId(item.id);
        try {
            await asmApi.syncTask(item.id);
            toastSuccess('已同步任务状态');
            tasksRes.reload({ silent: true });
        } catch (err) {
            toastError(err, '同步任务状态失败');
        } finally {
            setSyncingId('');
        }
    };

    const quickStop = item => {
        confirmAction({
            title: `确定停止任务「${item.name || item.target}」？`,
            onOk: async () => {
                try {
                    await asmApi.stopTask(item.id);
                    toastSuccess('已发送停止指令');
                    tasksRes.reload({ silent: true });
                } catch (err) {
                    toastError(err, '停止任务失败');
                }
            }
        });
    };

    const columns = [
        {
            title: '任务名称 / 目标',
            dataIndex: 'name',
            render: (_, item) => {
                const meta = providerMeta(item.provider);
                return (
                    <div className="asm-provider-badge">
                        {meta.logo && <img src={meta.logo} alt={meta.label} className="asm-provider-logo" />}
                        <div>
                            <Space spacing={6} wrap>
                                <Text strong>{item.name || item.target || item.id}</Text>
                                {item.project_id && (
                                    <Tag size="small" color="blue">{projectMap.get(item.project_id) || item.project_id}</Tag>
                                )}
                                {item.batch_size > 1 && (
                                    <Tag size="small" color="purple">批次 {item.batch_index + 1}/{item.batch_size}</Tag>
                                )}
                                {item.creation_source === 'agent_mcp' && <Tag size="small" color="cyan">Agent 下发</Tag>}
                            </Space>
                            <div className="asm-mono">
                                <Text type="tertiary" size="small">{item.target}</Text>
                            </div>
                        </div>
                    </div>
                );
            }
        },
        {
            title: '所属资源',
            dataIndex: 'resource_name',
            width: 160,
            render: (_, item) => (
                <div>
                    <div><Text size="small" strong>{item.resource_name || item.resource_id}</Text></div>
                    <Text type="tertiary" size="small">{providerMeta(item.provider).label}</Text>
                </div>
            )
        },
        {
            title: '扫描进度',
            dataIndex: 'status',
            width: 175,
            render: (_, item) => {
                const st = taskStatusMeta(item.status);
                return (
                    <Space vertical align="start" spacing={4} style={{ width: '100%' }}>
                        <Space spacing={6}>
                            <Tag color={st.color}>{st.label}</Tag>
                            {item.stage && <Text type="tertiary" size="small">{item.stage}</Text>}
                        </Space>
                        <Progress percent={Number(item.progress || 0)} size="small" style={{ width: 130 }} aria-label="任务进度" />
                    </Space>
                );
            }
        },
        {
            title: '结果与生态同步',
            dataIndex: 'result_sync',
            width: 195,
            render: (sync, item) => {
                const sm = syncStatusMeta(sync?.status);
                const hasIngested = Number(item.ingested_assets || 0) > 0 || Number(item.ingested_vulns || 0) > 0;
                return (
                    <Space vertical align="start" spacing={2}>
                        <Space spacing={4} wrap>
                            <Tag color={sm.color}>{sm.label}</Tag>
                            {hasIngested && (
                                <Tag size="small" color="green">
                                    已汇入 {item.ingested_assets || 0} 资产 / {item.ingested_vulns || 0} 漏洞
                                </Tag>
                            )}
                        </Space>
                        <Text type="tertiary" size="small">
                            {sync?.completed_types || 0}/{sync?.total_types || 0} 类 · {sync?.item_count || 0} 条本地记录
                        </Text>
                    </Space>
                );
            }
        },
        {
            title: '创建时间',
            dataIndex: 'created_at',
            width: 155,
            render: v => formatDateTime(v)
        },
        {
            title: '操作',
            key: 'actions',
            width: 300,
            render: (_, item) => (
                <Space wrap spacing={6}>
                    <Button size="small" type="primary" theme="light" onClick={() => onSelectTask(item.id)}>
                        结果与详情
                    </Button>
                    {canImportAssets && (
                        <Button
                            size="small"
                            icon={<IconCloudUploadStroked />}
                            onClick={() => onOpenImportAssets(item, [])}
                            title="导入统一资产库"
                        >
                            入资产库
                        </Button>
                    )}
                    {canImportVulns && (
                        <Button
                            size="small"
                            icon={<IconShield />}
                            onClick={() => onOpenImportVulns(item, [])}
                            title="导入漏洞管理"
                        >
                            入漏洞库
                        </Button>
                    )}
                    {canAssess && item.project_id && (
                        <Button
                            size="small"
                            icon={<IconArrowRight />}
                            onClick={() => navigate(`/deep-assessments?create=1&project_id=${encodeURIComponent(item.project_id)}`)}
                            title="基于该项目资产发起深度测评"
                        >
                            深度测评
                        </Button>
                    )}
                    <Button
                        size="small"
                        theme="borderless"
                        icon={<IconSync />}
                        loading={syncingId === item.id}
                        onClick={() => quickSync(item)}
                        aria-label="同步进度"
                    />
                    {canManage && ['running', 'submitted', 'waiting'].includes(item.status) && (
                        <Button
                            size="small"
                            theme="borderless"
                            type="danger"
                            icon={<IconStop />}
                            onClick={() => quickStop(item)}
                            aria-label="停止任务"
                        />
                    )}
                </Space>
            )
        }
    ];

    const hasNoResourcesAndNoTasks = !tasksRes.loading && resources.length === 0 && items.length === 0 && !filters.query && !filters.status && !filters.provider;

    return (
        <>
            <ErrorBanner error={tasksRes.error} onRetry={tasksRes.reload} />
            <SectionCard
                title="扫描任务列表"
                extra={<Text type="tertiary" size="small">{`共 ${total} 个任务`}</Text>}
            >
                {hasNoResourcesAndNoTasks ? (
                    <div className="asm-empty-guide">
                        <Text strong>尚未配置外部 ASM 测绘资源</Text>
                        <Text type="tertiary" size="small">
                            先接入 ARL（灯塔）、XingRin（星环）或 ScopeSentry 服务连接，即可在此统一下发扫描、浏览本地快照或交由 Pi Agent 自动复核。
                        </Text>
                        {canManage && onOpenAddResource && (
                            <Button theme="solid" type="primary" icon={<IconPlus />} onClick={onOpenAddResource}>
                                新增 ASM 资源
                            </Button>
                        )}
                    </div>
                ) : (
                    <>
                        <div className="asm-toolbar">
                            <div className="asm-filter-bar">
                                {projectOptions.length > 1 && (
                                    <Select
                                        optionList={projectOptions}
                                        value={filters.projectId || ''}
                                        onChange={val => setFilters(prev => ({ ...prev, projectId: val || '', page: 1 }))}
                                        filter
                                        style={{ width: 160 }}
                                    />
                                )}
                                <Select
                                    optionList={PROVIDER_FILTER_OPTIONS}
                                    value={filters.provider}
                                    onChange={val => setFilters(prev => ({ ...prev, provider: val || '', page: 1 }))}
                                    style={{ width: 145 }}
                                />
                                <Select
                                    optionList={resourceOptions}
                                    value={filters.resourceId}
                                    onChange={val => setFilters(prev => ({ ...prev, resourceId: val || '', page: 1 }))}
                                    style={{ width: 165 }}
                                />
                                <Select
                                    optionList={STATUS_FILTER_OPTIONS}
                                    value={filters.status}
                                    onChange={val => setFilters(prev => ({ ...prev, status: val || '', page: 1 }))}
                                    style={{ width: 145 }}
                                />
                                <Input
                                    prefix={<IconSearch />}
                                    value={queryDraft}
                                    onChange={setQueryDraft}
                                    onEnterPress={() => setFilters(prev => ({ ...prev, query: queryDraft.trim(), page: 1 }))}
                                    placeholder="搜索任务名、目标或任务 ID"
                                    style={{ width: 240 }}
                                    showClear
                                />
                                <Button onClick={() => setFilters(prev => ({ ...prev, query: queryDraft.trim(), page: 1 }))}>
                                    查询
                                </Button>
                            </div>
                        </div>
                        <DataTable
                            columns={columns}
                            dataSource={items}
                            loading={tasksRes.loading}
                            emptyText="暂无符合条件的 ASM 扫描任务"
                            pagination={{
                                currentPage: filters.page,
                                pageSize: filters.pageSize,
                                total,
                                onPageChange: page => setFilters(prev => ({ ...prev, page })),
                                onPageSizeChange: pageSize => setFilters(prev => ({ ...prev, page: 1, pageSize }))
                            }}
                        />
                    </>
                )}
            </SectionCard>
        </>
    );
}
