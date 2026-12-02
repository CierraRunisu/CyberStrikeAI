import { SideSheet, Spin } from '@douyinfe/semi-ui';
import { useResource } from '../../components/hooks';
import { ErrorBanner } from '../../components/ui';
import { useT } from '../../lib/i18n';
import { api } from '../../lib/http';
import RecordGraph from '../graph/RecordGraph';

export default function ConversationGraph({ item, onClose }) {
    const t = useT();
    const { data, error, loading, reload } = useResource(
        () => api.get('/attack-chain/' + encodeURIComponent(item.id), undefined, { timeout: 310000 }), [item.id]);
    return <SideSheet visible width="min(900px, 95vw)" onCancel={onClose} title={t('contextMenu.viewAttackChain') + ' · ' + item.title}>
        <ErrorBanner error={error} onRetry={reload} />
        {loading && <Spin />}
        {data && <RecordGraph nodes={data.nodes || []} edges={data.edges || []} filename={'conversation-' + item.id} />}
    </SideSheet>;
}
