/** 任务专属加密测试凭据库（AES-256-GCM 静态加密，前端永不回显明文，支撑多账号越权对照）。 */
import { useRef, useState } from 'react';
import { Button, Form, Space, Tag, Typography } from '@douyinfe/semi-ui';
import { IconDelete, IconPlus } from '@douyinfe/semi-icons';
import { useResource } from '../../components/hooks';
import { confirmAction, DataTable, Drawer, ErrorBanner, SectionCard, toastError, toastSuccess } from '../../components/ui';
import { api } from '../../lib/http';

const { Text } = Typography;

const AUTH_KIND_LABELS = {
    password: '账号密码',
    bearer: 'Bearer Token',
    cookie: 'Session Cookie',
    api_key: 'API Key',
    header: '自定义 Header',
    other: '其他凭据'
};

function CredentialEditor({ endpoint, item, onClose, onSaved }) {
    const formRef = useRef(null);
    const [saving, setSaving] = useState(false);
    const [error, setError] = useState(null);
    const isEdit = Boolean(item?.id);

    const submit = async values => {
        setSaving(true);
        setError(null);
        try {
            const payload = {
                label: String(values.label || '').trim(),
                role_tag: String(values.role_tag || '').trim(),
                auth_kind: values.auth_kind || 'password',
                username: String(values.username || '').trim(),
                target_scope: String(values.target_scope || '').trim(),
                secret: String(values.secret || ''),
                notes: String(values.notes || '').trim()
            };
            if (isEdit) {
                await api.put(`${endpoint}/${encodeURIComponent(item.id)}`, { ...payload, revision: item.revision });
            } else {
                await api.post(endpoint, payload);
            }
            toastSuccess('测试凭据已加密保存');
            onSaved?.();
        } catch (err) {
            setError(err);
        } finally {
            setSaving(false);
        }
    };

    return (
        <Drawer
            visible
            title={isEdit ? '编辑测试凭据' : '新增测试凭据'}
            aria-label={isEdit ? '编辑测试凭据' : '新增测试凭据'}
            onCancel={onClose}
            width={520}
            closable={!saving}
            closeOnEsc={!saving}
            maskClosable={!saving}
            footer={(
                <div className="assessment-form-actions">
                    <Button onClick={onClose} disabled={saving}>取消</Button>
                    <Button theme="solid" type="primary" onClick={() => formRef.current?.submitForm()} loading={saving}>
                        加密保存
                    </Button>
                </div>
            )}
        >
            <Text type="tertiary">
                口令/令牌采用 AES-256-GCM 绑定当前测评 ID 静态加密存储，列表不回显明文；活跃 Worker 可通过 assessment_credentials 工具按角色取用做水平/垂直越权对照，回执落库自动脱敏。
            </Text>
            <Form
                getFormApi={inst => { formRef.current = inst; }}
                initValues={{ auth_kind: 'password', ...item, secret: '' }}
                labelPosition="top"
                onSubmit={submit}
                disabled={saving}
            >
                <div className="assessment-form-grid">
                    <Form.Input
                        field="label"
                        label="凭据名称"
                        placeholder="例如：普通买家账号 A"
                        maxLength={120}
                        rules={[{ required: true, message: '请填写凭据名称' }]}
                    />
                    <Form.Input
                        field="role_tag"
                        label="角色标识（推荐）"
                        placeholder="例如：admin / user_a / user_b"
                        maxLength={80}
                    />
                    <Form.Select
                        field="auth_kind"
                        label="认证方式"
                        optionList={Object.entries(AUTH_KIND_LABELS).map(([value, label]) => ({ value, label }))}
                        style={{ width: '100%' }}
                    />
                    <Form.Input
                        field="username"
                        label="账号名 / Header 名（选填）"
                        placeholder="例如：alice@corp.test 或 X-Api-Key"
                        maxLength={200}
                    />
                </div>
                <Form.Input
                    field="target_scope"
                    label="适用目标或登录入口（选填）"
                    placeholder="例如：https://app.example.com/api/login"
                    maxLength={240}
                />
                <Form.Input
                    field="secret"
                    mode="password"
                    label={isEdit ? `密码 / Token（留空保留原密文 ${item.secret_hint || ''}）` : '密码 / Token 原文'}
                    placeholder={isEdit ? '不修改密文请留空' : '输入密码、Bearer Token 或 Cookie 值'}
                    rules={isEdit ? [] : [{ required: true, message: '请填写密码或令牌内容' }]}
                />
                <Form.TextArea field="notes" label="测试说明（选填）" rows={2} maxLength={1000} />
                <ErrorBanner error={error} />
            </Form>
        </Drawer>
    );
}

export default function TaskCredentialsCard({ id, canWrite, reloadToken }) {
    const endpoint = `/deep-assessments/${id}/credentials`;
    const resource = useResource(() => api.get(endpoint), [endpoint, reloadToken]);
    const items = resource.data?.credentials || [];
    const [editing, setEditing] = useState(null);

    const removeCred = record => {
        confirmAction({
            title: '删除测试凭据',
            content: `确认删除测试凭据「${record.label}」？`,
            okText: '删除',
            onOk: async () => {
                try {
                    await api.del(`${endpoint}/${encodeURIComponent(record.id)}`);
                    toastSuccess('已删除测试凭据');
                    resource.reload();
                } catch (err) {
                    toastError(err, '删除失败');
                }
            }
        });
    };

    const columns = [
        { title: '凭据名称', dataIndex: 'label', render: (v, r) => <Text strong>{v || r.id}</Text> },
        {
            title: '角色标签',
            dataIndex: 'role_tag',
            width: 120,
            render: v => v ? <Tag size="small" color="cyan">{v}</Tag> : '—'
        },
        {
            title: '认证类型',
            dataIndex: 'auth_kind',
            width: 130,
            render: v => <Tag size="small">{AUTH_KIND_LABELS[v] || v}</Tag>
        },
        { title: '账号 / 标识', dataIndex: 'username', render: v => v || '—' },
        { title: '密文掩码', dataIndex: 'secret_hint', width: 120, render: v => <Text code>{v || '••••'}</Text> },
        { title: '适用范围', dataIndex: 'target_scope', render: v => v || '—' },
        ...(canWrite ? [{
            title: '操作',
            width: 140,
            render: (_, record) => (
                <Space>
                    <Button size="small" theme="borderless" onClick={() => setEditing(record)}>编辑</Button>
                    <Button size="small" type="danger" theme="borderless" icon={<IconDelete />} onClick={() => removeCred(record)} />
                </Space>
            )
        }] : [])
    ];

    return (
        <SectionCard
            title="任务专属测试凭据库（静态加密）"
            description="配置多角色测试账号（如 admin / user_a / user_b）供 Worker 按需执行越权与鉴权对比，口令加密存储且回执自动脱敏。"
            extra={canWrite ? (
                <Button icon={<IconPlus />} size="small" onClick={() => setEditing({ auth_kind: 'password' })}>
                    新增凭据
                </Button>
            ) : null}
        >
            <ErrorBanner error={resource.error} onRetry={resource.reload} />
            <DataTable
                columns={columns}
                dataSource={items}
                rowKey="id"
                loading={resource.loading}
                pagination={false}
                emptyText="暂未配置测试账号凭据。"
            />
            {editing && canWrite ? (
                <CredentialEditor
                    endpoint={endpoint}
                    item={editing}
                    onClose={() => setEditing(null)}
                    onSaved={() => {
                        setEditing(null);
                        resource.reload();
                    }}
                />
            ) : null}
        </SectionCard>
    );
}
