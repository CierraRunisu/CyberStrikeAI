/** Planner 假设账本、利用能力账本与五维路由穷尽门禁（Discovery Gate）状态面板。 */
import { Button, Space, Tag, Typography } from '@douyinfe/semi-ui';
import { useResource } from '../../components/hooks';
import { DataTable, ErrorBanner, SectionCard } from '../../components/ui';
import { api } from '../../lib/http';

const { Text } = Typography;

export default function PlannerLedgerCard({ id, reloadToken }) {
    const resource = useResource(() => api.get(`/deep-assessments/${id}/ledger`), [id, reloadToken]);
    const data = resource.data;
    const hypotheses = data?.hypotheses || [];
    const capabilities = data?.capabilities || [];
    const discoveries = data?.discovery_artifacts || [];
    const policy = data?.capability_policy || 'shadow';

    const openHyps = hypotheses.filter(item => item.status === 'open').length;
    const closedHyps = hypotheses.filter(item => item.status === 'closed').length;
    const verifiedCaps = capabilities.filter(item => item.status === 'held' && item.verified).length;

    const hypColumns = [
        {
            title: '状态',
            dataIndex: 'status',
            width: 90,
            render: val => <Tag size="small" color={val === 'closed' ? 'grey' : 'blue'}>{val === 'closed' ? '已关闭' : '探索中'}</Tag>
        },
        { title: '规划假设', dataIndex: 'hypothesis' },
        {
            title: '关闭原因 / 重开依据',
            width: 260,
            render: (_, row) => row.reopen_reason
                ? `重开：${row.reopen_reason}`
                : (row.close_reason || row.direction || '—')
        }
    ];

    const capColumns = [
        {
            title: '状态',
            dataIndex: 'status',
            width: 110,
            render: (val, row) => {
                if (val === 'held') {
                    return <Tag size="small" color={row.verified ? 'green' : 'amber'}>{row.verified ? '已验证持有' : '持有待证'}</Tag>;
                }
                if (val === 'closed') return <Tag size="small" color="grey">不可达</Tag>;
                return <Tag size="small" color="cyan">待获取</Tag>;
            }
        },
        {
            title: '主体 · 动作 → 客体',
            render: (_, row) => <Text strong>{`${row.holder} · ${row.verb} → ${row.object}`}</Text>
        },
        { title: '验证依据', dataIndex: 'evidence_note', render: val => val || '—' }
    ];

    const discColumns = [
        { title: '目标面', dataIndex: 'surface', width: 200 },
        {
            title: '五维核验状态',
            dataIndex: 'complete',
            width: 120,
            render: val => <Tag size="small" color={val ? 'green' : 'amber'}>{val ? '五项齐全' : '尚有缺项'}</Tag>
        },
        {
            title: '字典 / 嵌套 / 参数 / 方法 / 静态审查',
            render: (_, row) => (
                <Text size="small" type="tertiary">
                    {`字典 ${row.wordlist || '—'}(${row.entries_tested || 0}) · 嵌套 ${(row.nested_paths || []).length} · 参数 ${(row.parameters_tested || []).length} · 方法 ${(row.method_matrix || []).join('/')} · JS/文档 ${(row.static_docs_js || []).length}`}
                </Text>
            )
        }
    ];

    return (
        <SectionCard
            title="规划双账本与路由发现门禁"
            description="已关闭假设阻止同方向无效打转；宣称路由空间穷尽须集齐五项发现工件。"
            extra={(
                <Space>
                    <Tag color={policy === 'strict' ? 'red' : 'blue'}>
                        {policy === 'strict' ? '能力账本：Strict 强门禁' : '能力账本：Shadow 引导'}
                    </Tag>
                    <Button size="small" onClick={() => resource.reload()} loading={resource.loading}>刷新</Button>
                </Space>
            )}
        >
            <ErrorBanner error={resource.error} onRetry={() => resource.reload()} />
            <div className="assessment-tab assessment-coverage">
                <Space wrap>
                    <Tag color="blue">{`开启假设 · ${openHyps}`}</Tag>
                    <Tag color="grey">{`已关闭假设 · ${closedHyps}`}</Tag>
                    <Tag color="green">{`已验证利用能力 · ${verifiedCaps} / ${capabilities.length}`}</Tag>
                    <Tag color="purple">{`路由发现工件 · ${discoveries.length}`}</Tag>
                </Space>
                {hypotheses.length > 0 ? (
                    <section>
                        <Text strong>假设账本（Hypotheses）</Text>
                        <DataTable columns={hypColumns} dataSource={hypotheses} rowKey="id" pagination={hypotheses.length > 6 ? undefined : false} />
                    </section>
                ) : null}
                {capabilities.length > 0 ? (
                    <section>
                        <Text strong>利用能力账本（Capabilities）</Text>
                        <DataTable columns={capColumns} dataSource={capabilities} rowKey="id" pagination={capabilities.length > 6 ? undefined : false} />
                    </section>
                ) : null}
                {discoveries.length > 0 ? (
                    <section>
                        <Text strong>五维路由发现工件（Discovery Gate）</Text>
                        <DataTable columns={discColumns} dataSource={discoveries} rowKey="surface" pagination={false} />
                    </section>
                ) : null}
                {!resource.loading && hypotheses.length === 0 && capabilities.length === 0 && discoveries.length === 0 ? (
                    <Text type="tertiary">规划器与执行步骤产生假设、能力或路由枚举工件后在此展示。</Text>
                ) : null}
            </div>
        </SectionCard>
    );
}
