import { Typography } from '@douyinfe/semi-ui';
import { SectionCard } from '../../components/ui';
import { useT } from '../../lib/i18n';
import { readScopeObject } from './helpers';

const { Text } = Typography;

function readList(value) {
    if (value == null) return [];
    if (!Array.isArray(value) || value.some(item => item != null && typeof item !== 'string')) return null;
    return value.filter(item => item?.trim());
}

function ScopeList({ label, values }) {
    if (!values.length) return null;
    return (
        <div>
            <Text strong>{label}</Text>
            <ul className="project-scope-list">
                {values.map((value, index) => <li key={index}><code>{value}</code></li>)}
            </ul>
        </div>
    );
}

function formatWindowEntry(item) {
    if (!item || typeof item !== 'object') return '';
    const prefix = item.label ? `${item.label}: ` : '';
    if (item.start || item.end) {
        return `${prefix}${item.start || '?'} -> ${item.end || '?'}`;
    }
    const days = Array.isArray(item.days) && item.days.length ? item.days.join(',') : 'daily';
    return `${prefix}[${item.timezone || 'UTC'}] ${days} ${item.start_clock || '00:00'}-${item.end_clock || '24:00'}`;
}

export default function ScopePanel({ scopeJSON = '' }) {
    const t = useT();
    const scope = readScopeObject(scopeJSON ?? '');
    const targets = readList(scope?.targets);
    const exclusions = readList(scope?.exclude);
    const authWindows = Array.isArray(scope?.authorized_windows)
        ? scope.authorized_windows.map(formatWindowEntry).filter(Boolean)
        : [];
    const blackoutWindows = Array.isArray(scope?.blackout_windows)
        ? scope.blackout_windows.map(formatWindowEntry).filter(Boolean)
        : [];
    const defaultModelProfile = typeof scope?.default_model_profile === 'string' ? scope.default_model_profile.trim() : '';
    const notes = scope?.notes ?? '';
    const valid = scope !== null && targets !== null && exclusions !== null && typeof notes === 'string';
    const hasAnyContent = Boolean(
        (targets && targets.length)
        || (exclusions && exclusions.length)
        || authWindows.length
        || blackoutWindows.length
        || defaultModelProfile
        || (typeof notes === 'string' && notes.trim())
    );

    return (
        <SectionCard
            title={t('projects.savedScopeTitle', null, '已保存的授权范围')}
            description={t('projects.savedScopeHint', null, '资产库另行同步，任务目标在任务中单独指定。')}
            bodyClassName="project-detail-stack project-scope"
        >
            {!valid ? (
                <Text type="warning">{t('projects.savedScopeInvalid', null, '无法显示已保存的范围，请在设置中检查 JSON 和字段类型。')}</Text>
            ) : hasAnyContent ? (
                <>
                    <ScopeList label={t('projects.scopeTargets', null, '目标')} values={targets} />
                    <ScopeList label={t('projects.scopeExclusions', null, '排除项')} values={exclusions} />
                    <ScopeList label={t('projects.authorizedWindows')} values={authWindows} />
                    <ScopeList label={t('projects.blackoutWindows')} values={blackoutWindows} />
                    {defaultModelProfile ? (
                        <div>
                            <Text strong>{t('projects.defaultModelProfile')}</Text>
                            <div className="project-scope-notes"><code>{defaultModelProfile}</code></div>
                        </div>
                    ) : null}
                    {notes.trim() && (
                        <div>
                            <Text strong>{t('projects.scopeNotes', null, '备注')}</Text>
                            <div className="project-scope-notes">{notes}</div>
                        </div>
                    )}
                </>
            ) : (
                <Text type="tertiary">{t('projects.savedScopeEmpty', null, '尚未配置目标、排除项或备注。')}</Text>
            )}
        </SectionCard>
    );
}
