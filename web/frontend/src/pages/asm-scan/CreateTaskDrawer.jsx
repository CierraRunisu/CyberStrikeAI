import { useEffect, useMemo, useState } from 'react';
import {
    Banner, Button, Input, InputNumber, Radio, RadioGroup, Select, Space, Spin, Switch, Tag, TextArea, Typography
} from '@douyinfe/semi-ui';
import { useAuth } from '../../lib/auth';
import { useT } from '../../lib/i18n';
import { activeProjectOptions } from '../../lib/project-options';
import { Drawer, KeyValueList, toastError, toastSuccess } from '../../components/ui';
import { DEFAULT_TASK_CENTER_PROMPT, asmApi, providerMeta } from './api';

const { Text } = Typography;

const ARL_DIRECT_FLAGS = [
    { key: 'domain_brute', label: '子域名爆破' },
    { key: 'alt_dns', label: '智能 DNS 字典' },
    { key: 'dns_query_plugin', label: 'DNS 查询插件' },
    { key: 'search_engines', label: '搜索引擎收集' },
    { key: 'port_scan', label: '端口扫描' },
    { key: 'service_detection', label: '服务识别' },
    { key: 'os_detection', label: '操作系统识别' },
    { key: 'skip_scan_cdn_ip', label: '跳过 CDN IP' },
    { key: 'site_identify', label: '站点识别' },
    { key: 'site_capture', label: '站点截图' },
    { key: 'site_spider', label: '站点爬虫' },
    { key: 'file_leak', label: '文件泄露检测' },
    { key: 'ssl_cert', label: 'SSL 证书获取' },
    { key: 'nuclei_scan', label: 'Nuclei 漏洞扫描' },
    { key: 'web_info_hunter', label: 'WebInfoHunter (WIH)' }
];

const DEFAULT_ARL_OPTIONS = {
    task_mode: 'direct',
    policy_id: '',
    port_scan_type: 'top100',
    domain_brute_type: 'test',
    domain_brute: false,
    alt_dns: false,
    dns_query_plugin: false,
    search_engines: false,
    port_scan: true,
    service_detection: true,
    os_detection: false,
    skip_scan_cdn_ip: true,
    site_identify: true,
    site_capture: false,
    site_spider: false,
    file_leak: false,
    ssl_cert: false,
    nuclei_scan: false,
    web_info_hunter: false
};

const DEFAULT_XINGRIN_OPTIONS = {
    port_scan: true,
    site_identify: true,
    site_capture: false,
    nuclei_scan: false,
    subdomain_discovery: false,
    directory_scan: false,
    url_fetch: false,
    ports: '80,443,8080,8083',
    rate_limit: 20,
    concurrency: 5,
    engine_ids: []
};

const DEFAULT_SCOPESENTRY_OPTIONS = {
    mode: 'low_load',
    template_id: '',
    template_verification_token: '',
    port_scan: true,
    site_identify: true,
    site_capture: false,
    tls_probe: false,
    ports: '80,443,8080,8082',
    concurrency: 20,
    all_nodes: true,
    node_names: []
};

export default function CreateTaskDrawer({ visible, resources, initialResourceId, initialPrefill, projects, roles, onGoAddResource, onCancel, onCreated }) {
    const t = useT();
    const { hasPermission } = useAuth();
    const canUseAgent = hasPermission('agent:execute') && hasPermission('chat:write');

    const enabledResources = useMemo(
        () => (Array.isArray(resources) ? resources.filter(r => r.enabled !== false) : []),
        [resources]
    );

    const [resourceId, setResourceId] = useState('');
    const [name, setName] = useState('');
    const [target, setTarget] = useState('');
    const [projectId, setProjectId] = useState('');
    const [autoIngest, setAutoIngest] = useState(true);

    const [arlOpts, setArlOpts] = useState(DEFAULT_ARL_OPTIONS);
    const [xingrinOpts, setXingrinOpts] = useState(DEFAULT_XINGRIN_OPTIONS);
    const [ssOpts, setSsOpts] = useState(DEFAULT_SCOPESENTRY_OPTIONS);

    const [loadingDynamic, setLoadingDynamic] = useState(false);
    const [policies, setPolicies] = useState([]);
    const [engines, setEngines] = useState([]);
    const [templates, setTemplates] = useState([]);
    const [nodes, setNodes] = useState([]);
    const [selectedTemplateDetail, setSelectedTemplateDetail] = useState(null);

    const [agentEnabled, setAgentEnabled] = useState(false);
    const [agentMode, setAgentMode] = useState('single');
    const [roleName, setRoleName] = useState('默认');
    const [reviewMode, setReviewMode] = useState('off');
    const [agentPrompt, setAgentPrompt] = useState(DEFAULT_TASK_CENTER_PROMPT);
    const [submitting, setSubmitting] = useState(false);

    const selectedResource = useMemo(
        () => enabledResources.find(r => r.id === resourceId) || null,
        [enabledResources, resourceId]
    );
    const provider = selectedResource?.provider || '';

    useEffect(() => {
        if (!visible) return;
        setName(initialPrefill?.name || '');
        setTarget(initialPrefill?.targets || '');
        setProjectId(initialPrefill?.projectId || '');
        setAutoIngest(true);
        setSelectedTemplateDetail(null);
    }, [visible, initialPrefill]);

    useEffect(() => {
        if (!visible) return;
        if (initialResourceId && enabledResources.some(r => r.id === initialResourceId)) {
            setResourceId(initialResourceId);
            return;
        }
        setResourceId(prev => (prev && enabledResources.some(r => r.id === prev) ? prev : (enabledResources[0]?.id || '')));
    }, [visible, initialResourceId, enabledResources]);

    useEffect(() => {
        if (!visible || !resourceId || !provider) return;
        let cancelled = false;
        setLoadingDynamic(true);
        setPolicies([]);
        setEngines([]);
        setTemplates([]);
        setNodes([]);
        setSelectedTemplateDetail(null);

        const load = async () => {
            try {
                if (provider === 'arl') {
                    const res = await asmApi.listTaskOptions(resourceId, { kind: 'policies', page: 1, page_size: 100 });
                    if (!cancelled) setPolicies(Array.isArray(res?.items) ? res.items : []);
                } else if (provider === 'xingrin') {
                    const res = await asmApi.listTaskOptions(resourceId, { kind: 'engines', page: 1, page_size: 100 });
                    if (!cancelled) setEngines(Array.isArray(res?.items) ? res.items : []);
                } else if (provider === 'scopesentry') {
                    const [tplRes, nodeRes] = await Promise.all([
                        asmApi.listTaskOptions(resourceId, { kind: 'templates', page: 1, page_size: 100 }),
                        asmApi.listTaskOptions(resourceId, { kind: 'nodes', page: 1, page_size: 100 }).catch(() => ({ items: [] }))
                    ]);
                    if (!cancelled) {
                        setTemplates(Array.isArray(tplRes?.items) ? tplRes.items : []);
                        setNodes(Array.isArray(nodeRes?.items) ? nodeRes.items : []);
                    }
                }
            } catch {
                // Keep manual options usable even if dynamic list fails.
            } finally {
                if (!cancelled) setLoadingDynamic(false);
            }
        };
        load();
        return () => { cancelled = true; };
    }, [visible, resourceId, provider]);

    const handleSelectScopeSentryTemplate = async tplId => {
        setSsOpts(prev => ({ ...prev, template_id: tplId || '', template_verification_token: '' }));
        setSelectedTemplateDetail(null);
        if (!tplId || !resourceId) return;
        try {
            const detail = await asmApi.listTaskOptions(resourceId, { kind: 'template_detail', option_id: tplId });
            setSelectedTemplateDetail(detail);
            if (detail?.verification_token) {
                setSsOpts(prev => ({ ...prev, template_verification_token: detail.verification_token }));
            }
        } catch (err) {
            toastError(err, '读取 ScopeSentry 模板校验信息失败');
        }
    };

    const buildTaskOptions = () => {
        if (provider === 'arl') {
            if (arlOpts.task_mode === 'policy') {
                if (!arlOpts.policy_id) throw new Error('请选择 ARL 策略模板');
                return { task_mode: 'policy', policy_id: arlOpts.policy_id };
            }
            const out = { task_mode: 'direct', port_scan_type: arlOpts.port_scan_type, domain_brute_type: arlOpts.domain_brute_type };
            ARL_DIRECT_FLAGS.forEach(({ key }) => { out[key] = Boolean(arlOpts[key]); });
            return out;
        }
        if (provider === 'xingrin') {
            const out = {
                port_scan: Boolean(xingrinOpts.port_scan),
                site_identify: Boolean(xingrinOpts.site_identify),
                site_capture: Boolean(xingrinOpts.site_capture),
                nuclei_scan: Boolean(xingrinOpts.nuclei_scan),
                subdomain_discovery: Boolean(xingrinOpts.subdomain_discovery),
                directory_scan: Boolean(xingrinOpts.directory_scan),
                url_fetch: Boolean(xingrinOpts.url_fetch),
                ports: String(xingrinOpts.ports || '').trim(),
                rate_limit: Number(xingrinOpts.rate_limit || 20),
                concurrency: Number(xingrinOpts.concurrency || 5)
            };
            if (Array.isArray(xingrinOpts.engine_ids) && xingrinOpts.engine_ids.length > 0) {
                out.engine_ids = xingrinOpts.engine_ids.map(Number).filter(n => Number.isFinite(n));
            }
            return out;
        }
        if (provider === 'scopesentry') {
            if (ssOpts.mode === 'template') {
                if (!ssOpts.template_id) throw new Error('请选择 ScopeSentry 上游模板');
                if (!ssOpts.template_verification_token) throw new Error('模板校验令牌尚未就绪，请重新选择模板');
                return {
                    template_id: ssOpts.template_id,
                    template_verification_token: ssOpts.template_verification_token,
                    all_nodes: Boolean(ssOpts.all_nodes),
                    ...(ssOpts.all_nodes ? {} : { node_names: ssOpts.node_names })
                };
            }
            return {
                port_scan: Boolean(ssOpts.port_scan),
                site_identify: Boolean(ssOpts.site_identify),
                site_capture: Boolean(ssOpts.site_capture),
                tls_probe: Boolean(ssOpts.tls_probe),
                ports: String(ssOpts.ports || '').trim(),
                concurrency: Number(ssOpts.concurrency || 20),
                all_nodes: Boolean(ssOpts.all_nodes),
                ...(ssOpts.all_nodes ? {} : { node_names: ssOpts.node_names })
            };
        }
        return {};
    };

    const submitTask = async () => {
        if (!resourceId) {
            toastError('请先选择可用的 ASM 资源');
            return;
        }
        if (!target.trim()) {
            toastError('请输入已获授权的扫描目标');
            return;
        }
        let options;
        try {
            options = buildTaskOptions();
        } catch (validationErr) {
            toastError(validationErr);
            return;
        }

        setSubmitting(true);
        try {
            const payload = {
                name: name.trim(),
                target: target.trim(),
                project_id: projectId,
                auto_ingest: autoIngest,
                options,
                agent_trigger: agentEnabled ? {
                    enabled: true,
                    project_id: projectId,
                    agent_mode: agentMode,
                    role_name: roleName,
                    review_mode: reviewMode,
                    prompt: agentPrompt
                } : undefined
            };
            const created = await asmApi.createTask(resourceId, payload);
            toastSuccess('ASM 扫描任务已提交');
            onCreated?.(created);
            onCancel?.();
        } catch (err) {
            toastError(err, '创建 ASM 扫描任务失败');
        } finally {
            setSubmitting(false);
        }
    };

    const projectOptions = activeProjectOptions(projects, t);
    const roleOptions = useMemo(() => {
        const base = [{ value: '默认', label: '默认角色' }];
        (Array.isArray(roles) ? roles : []).forEach(r => {
            const key = r?.name || r;
            if (key && key !== '默认') base.push({ value: key, label: key });
        });
        return base;
    }, [roles]);

    return (
        <Drawer
            title="新建外部 ASM 扫描任务"
            visible={visible}
            onCancel={onCancel}
            width={680}
            confirmLoading={submitting}
            onOk={submitTask}
            okText="提交扫描任务"
        >
            <div className="asm-form-stack">
                {enabledResources.length === 0 && (
                    <Banner
                        type="warning"
                        bordered
                        closeIcon={null}
                        description={(
                            <Space wrap align="center" style={{ justifyContent: 'space-between', width: '100%' }}>
                                <span>暂无已启用的 ASM 资源，请先添加 ARL / 星环 / ScopeSentry 平台连接。</span>
                                {onGoAddResource && (
                                    <Button size="small" theme="solid" type="primary" onClick={onGoAddResource}>
                                        立即添加 ASM 资源
                                    </Button>
                                )}
                            </Space>
                        )}
                    />
                )}

                <div className="asm-form-grid-2">
                    <div className="asm-form-field">
                        <Text strong>选择 ASM 资源</Text>
                        <Select
                            value={resourceId}
                            onChange={val => setResourceId(val || '')}
                            optionList={enabledResources.map(r => ({
                                value: r.id,
                                label: `${r.name} (${providerMeta(r.provider).label})`
                            }))}
                            style={{ width: '100%' }}
                        />
                    </div>
                    <div className="asm-form-field">
                        <Text strong>关联项目（自动校验项目目标与排除边界）</Text>
                        <Select
                            placeholder="不绑定项目"
                            optionList={projectOptions}
                            value={projectId}
                            onChange={val => setProjectId(val || '')}
                            showClear
                            filter
                            style={{ width: '100%' }}
                        />
                    </div>
                </div>

                <div className="asm-form-field">
                    <Text strong>任务名称（可选）</Text>
                    <Input value={name} onChange={setName} placeholder="留空将自动按目标生成任务名" />
                </div>

                <div className="asm-form-field">
                    <Text strong>扫描目标（仅限明确授权的域名 / IP / CIDR，支持换行或空格分隔）</Text>
                    <TextArea rows={3} value={target} onChange={setTarget} placeholder="example.com&#10;192.0.2.0/24" className="asm-mono" />
                </div>

                <div className="asm-switch-item">
                    <div>
                        <Text strong size="small">完成后自动汇入统一资产库与漏洞管理</Text>
                        <div>
                            <Text type="tertiary" size="small">自动更新全局漏洞统计、资产扫描覆盖率、资产风险等级与告警通知</Text>
                        </div>
                    </div>
                    <Switch checked={autoIngest} onChange={setAutoIngest} />
                </div>

                {loadingDynamic && <Spin size="small" />}

                {provider === 'arl' && (
                    <div className="asm-subcard">
                        <Space align="center" style={{ justifyContent: 'space-between' }}>
                            <Text strong>ARL 2.6.3 任务模式</Text>
                            <RadioGroup
                                type="button"
                                value={arlOpts.task_mode}
                                onChange={e => setArlOpts(p => ({ ...p, task_mode: e.target.value }))}
                            >
                                <Radio value="direct">直接自定义扫描</Radio>
                                <Radio value="policy">使用 ARL 策略模板</Radio>
                            </RadioGroup>
                        </Space>

                        {arlOpts.task_mode === 'policy' ? (
                            <div className="asm-form-field">
                                <Text size="small" strong>选择上游 ARL 策略</Text>
                                <Select
                                    placeholder="选择已创建的 ARL 策略（可在资源页一键生成四级内置策略）"
                                    value={arlOpts.policy_id}
                                    onChange={v => setArlOpts(p => ({ ...p, policy_id: v || '' }))}
                                    optionList={policies.map(p => ({ value: String(p.id || p._id), label: `${p.name} (${p.id || p._id})` }))}
                                    filter
                                    style={{ width: '100%' }}
                                />
                            </div>
                        ) : (
                            <>
                                <div className="asm-form-grid-2">
                                    <div className="asm-form-field">
                                        <Text size="small" strong>端口扫描档位</Text>
                                        <Select
                                            value={arlOpts.port_scan_type}
                                            onChange={v => setArlOpts(p => ({ ...p, port_scan_type: v }))}
                                            optionList={[
                                                { value: 'test', label: '测试端口集 (test)' },
                                                { value: 'top100', label: '常见 TOP 100' },
                                                { value: 'top1000', label: '扩展 TOP 1000' },
                                                { value: 'all', label: '全端口 1-65535 (all)' }
                                            ]}
                                            style={{ width: '100%' }}
                                        />
                                    </div>
                                    <div className="asm-form-field">
                                        <Text size="small" strong>子域名字典级别</Text>
                                        <Select
                                            value={arlOpts.domain_brute_type}
                                            onChange={v => setArlOpts(p => ({ ...p, domain_brute_type: v }))}
                                            optionList={[
                                                { value: 'test', label: '小字典快速测试 (test)' },
                                                { value: 'big', label: '大字典深度枚举 (big)' }
                                            ]}
                                            style={{ width: '100%' }}
                                        />
                                    </div>
                                </div>
                                <div className="asm-switch-grid">
                                    {ARL_DIRECT_FLAGS.map(flag => (
                                        <div key={flag.key} className="asm-switch-item">
                                            <span>{flag.label}</span>
                                            <Switch
                                                size="small"
                                                checked={Boolean(arlOpts[flag.key])}
                                                onChange={v => setArlOpts(p => ({ ...p, [flag.key]: v }))}
                                            />
                                        </div>
                                    ))}
                                </div>
                            </>
                        )}
                    </div>
                )}

                {provider === 'xingrin' && (
                    <div className="asm-subcard">
                        <Text strong>XingRin v1.5.8 扫描参数</Text>
                        <div className="asm-form-grid-3">
                            <div className="asm-form-field">
                                <Text size="small" strong>扫描端口</Text>
                                <Input value={xingrinOpts.ports} onChange={v => setXingrinOpts(p => ({ ...p, ports: v }))} />
                            </div>
                            <div className="asm-form-field">
                                <Text size="small" strong>速率上限 (rate_limit)</Text>
                                <InputNumber min={1} max={1000} value={xingrinOpts.rate_limit} onChange={v => setXingrinOpts(p => ({ ...p, rate_limit: v }))} style={{ width: '100%' }} />
                            </div>
                            <div className="asm-form-field">
                                <Text size="small" strong>并发数 (concurrency)</Text>
                                <InputNumber min={1} max={200} value={xingrinOpts.concurrency} onChange={v => setXingrinOpts(p => ({ ...p, concurrency: v }))} style={{ width: '100%' }} />
                            </div>
                        </div>
                        {engines.length > 0 && (
                            <div className="asm-form-field">
                                <Text size="small" strong>选用上游扫描引擎（可选，留空按下方开关生成受控 YAML）</Text>
                                <Select
                                    multiple
                                    value={xingrinOpts.engine_ids}
                                    onChange={vals => setXingrinOpts(p => ({ ...p, engine_ids: vals }))}
                                    optionList={engines.map(e => ({ value: Number(e.id), label: `${e.name} (#${e.id})` }))}
                                    style={{ width: '100%' }}
                                />
                            </div>
                        )}
                        <div className="asm-switch-grid">
                            {[
                                ['port_scan', 'Naabu 端口扫描'],
                                ['site_identify', 'HTTPX 站点与指纹识别'],
                                ['subdomain_discovery', '子域名枚举'],
                                ['url_fetch', 'URL 采集与爬虫'],
                                ['directory_scan', '目录扫描 (FFUF)'],
                                ['site_capture', 'Playwright 截图'],
                                ['nuclei_scan', 'Nuclei 漏洞检测']
                            ].map(([key, label]) => (
                                <div key={key} className="asm-switch-item">
                                    <span>{label}</span>
                                    <Switch size="small" checked={Boolean(xingrinOpts[key])} onChange={v => setXingrinOpts(p => ({ ...p, [key]: v }))} />
                                </div>
                            ))}
                        </div>
                    </div>
                )}

                {provider === 'scopesentry' && (
                    <div className="asm-subcard">
                        <Space align="center" style={{ justifyContent: 'space-between' }}>
                            <Text strong>ScopeSentry v1.9.3 模板策略</Text>
                            <RadioGroup
                                type="button"
                                value={ssOpts.mode}
                                onChange={e => setSsOpts(p => ({ ...p, mode: e.target.value }))}
                            >
                                <Radio value="low_load">快速低负载参数</Radio>
                                <Radio value="template">复用上游任务模板</Radio>
                            </RadioGroup>
                        </Space>

                        {ssOpts.mode === 'template' ? (
                            <>
                                <div className="asm-form-field">
                                    <Text size="small" strong>选择 ScopeSentry 任务模板（自动获取校验令牌）</Text>
                                    <Select
                                        placeholder="选择上游任务模板"
                                        value={ssOpts.template_id}
                                        onChange={handleSelectScopeSentryTemplate}
                                        optionList={templates.map(tpl => ({ value: String(tpl.id || tpl._id), label: `${tpl.name} (${tpl.id || tpl._id})` }))}
                                        filter
                                        style={{ width: '100%' }}
                                    />
                                </div>
                                {selectedTemplateDetail?.capability_summary && (
                                    <KeyValueList
                                        columns={2}
                                        items={[
                                            { label: '校验状态', value: ssOpts.template_verification_token ? <Tag color="green">已核验令牌</Tag> : <Tag color="amber">待校验</Tag> },
                                            { label: '端口范围', value: selectedTemplateDetail.capability_summary.port_scope || '—' },
                                            {
                                                label: '启用能力',
                                                value: (selectedTemplateDetail.capability_summary.enabled_capabilities || []).join(', ') || '基础资产处理'
                                            }
                                        ]}
                                    />
                                )}
                            </>
                        ) : (
                            <>
                                <div className="asm-form-grid-2">
                                    <div className="asm-form-field">
                                        <Text size="small" strong>端口范围</Text>
                                        <Input value={ssOpts.ports} onChange={v => setSsOpts(p => ({ ...p, ports: v }))} />
                                    </div>
                                    <div className="asm-form-field">
                                        <Text size="small" strong>端口并发数</Text>
                                        <InputNumber min={1} max={200} value={ssOpts.concurrency} onChange={v => setSsOpts(p => ({ ...p, concurrency: v }))} style={{ width: '100%' }} />
                                    </div>
                                </div>
                                <div className="asm-switch-grid">
                                    {[
                                        ['port_scan', '端口与服务指纹'],
                                        ['site_identify', '站点与资产映射'],
                                        ['site_capture', '页面截图'],
                                        ['tls_probe', 'TLS 证书探测']
                                    ].map(([key, label]) => (
                                        <div key={key} className="asm-switch-item">
                                            <span>{label}</span>
                                            <Switch size="small" checked={Boolean(ssOpts[key])} onChange={v => setSsOpts(p => ({ ...p, [key]: v }))} />
                                        </div>
                                    ))}
                                </div>
                            </>
                        )}

                        <div className="asm-switch-item">
                            <Text size="small" strong>使用全部在线节点分布式执行</Text>
                            <Switch size="small" checked={ssOpts.all_nodes} onChange={v => setSsOpts(p => ({ ...p, all_nodes: v }))} />
                        </div>
                        {!ssOpts.all_nodes && nodes.length > 0 && (
                            <Select
                                multiple
                                placeholder="选择指定扫描节点"
                                value={ssOpts.node_names}
                                onChange={vals => setSsOpts(p => ({ ...p, node_names: vals }))}
                                optionList={nodes.map(n => ({ value: n.name || n.id, label: n.name || n.id }))}
                                style={{ width: '100%' }}
                            />
                        )}
                    </div>
                )}

                {canUseAgent && (
                    <div className="asm-subcard">
                        <div className="asm-switch-item">
                            <Text strong>扫描及本地化完成后自动创建新 Agent 对话进行深度分析</Text>
                            <Switch checked={agentEnabled} onChange={setAgentEnabled} />
                        </div>
                        {agentEnabled && (
                            <>
                                <div className="asm-form-grid-3">
                                    <div className="asm-form-field">
                                        <Text size="small" strong>Pi Agent 模式</Text>
                                        <Select
                                            value={agentMode}
                                            onChange={setAgentMode}
                                            optionList={[
                                                { value: 'single', label: '单代理模式 (single)' },
                                                { value: 'plan_execute', label: '规划执行 (plan_execute)' },
                                                { value: 'supervisor', label: '多代理协同 (supervisor)' },
                                                { value: 'deep', label: '深度探索 (deep)' }
                                            ]}
                                            style={{ width: '100%' }}
                                        />
                                    </div>
                                    <div className="asm-form-field">
                                        <Text size="small" strong>角色预设</Text>
                                        <Select value={roleName} onChange={setRoleName} optionList={roleOptions} style={{ width: '100%' }} />
                                    </div>
                                    <div className="asm-form-field">
                                        <Text size="small" strong>人机协同审批 (HITL)</Text>
                                        <Select
                                            value={reviewMode}
                                            onChange={setReviewMode}
                                            optionList={[
                                                { value: 'off', label: '免审批自动执行' },
                                                { value: 'approval', label: '敏感操作需审批' }
                                            ]}
                                            style={{ width: '100%' }}
                                        />
                                    </div>
                                </div>
                                <div className="asm-form-field">
                                    <Text size="small" strong>自动分析提示词</Text>
                                    <TextArea rows={4} value={agentPrompt} onChange={setAgentPrompt} />
                                </div>
                            </>
                        )}
                    </div>
                )}
            </div>
        </Drawer>
    );
}
