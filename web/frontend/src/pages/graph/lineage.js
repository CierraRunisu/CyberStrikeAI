const RELATIONS = {
    plans: '规划', guides: '指引', depends_on: '依赖', produces: '产出', supports: '支持',
    derives: '派生', reviews: '复核', informs: '提供依据', executes: '执行', records: '记录',
    summarizes: '归纳', discovered_on: '发现关联', leads_to: '引出', enables: '提供条件',
    exploits: '利用关联', contains: '包含', part_of: '属于', links_vuln: '关联漏洞'
};

const VERDICTS = {
    confirmed: '已确认', open: '待确认', reported: '待独立复核', inconclusive: '复核未定',
    unreviewed: '历史待核对', refuted: '已否定', false_positive: '误报', fixed: '已修复', ignored: '已忽略'
};
const PENDING = new Set(['open', 'reported', 'unreviewed', 'inconclusive']);

export function makeLineage(nodes, edges, project = false) {
    const byId = new Map(nodes.map(raw => {
        const kind = project ? raw.type : raw.kind;
        const result = project ? kind === 'vulnerability' : kind === 'finding';
        const verdict = project ? raw.vulnerability_status : raw.state;
        return [raw.id, {
            id: raw.id, kind, result, title: raw.title || raw.summary || raw.label || raw.id,
            status: result ? VERDICTS[verdict] || '状态未记录' : '',
            group: result && (verdict === 'confirmed' ? '已确认' : PENDING.has(verdict) ? '待确认' : '')
        }];
    }));
    const incoming = new Map(), outgoing = new Map();
    for (const id of byId.keys()) {
        incoming.set(id, []);
        outgoing.set(id, []);
    }
    const links = [];
    for (const raw of edges) {
        let {source, target} = raw;
        if (!byId.has(source) || !byId.has(target)) continue;
        const type = raw.type || raw.relation;
        // Older project records express "finding discovered_on target". For
        // reading, start at the asset in either spelling of this relation.
        if (project && type === 'discovered_on' && byId.get(target).kind === 'target' && byId.get(source).kind !== 'target') {
            [source, target] = [target, source];
        }
        const edge = {source, target, label: RELATIONS[type] || type || '关联', tentative: raw.confidence === 'tentative'};
        links.push(edge);
        incoming.get(target).push(edge);
        outgoing.get(source).push(edge);
    }
    return {byId, incoming, outgoing, links};
}

// Breadth-first distances also terminate on historical graphs with feedback edges.
function distances(graph, start, reverse, certainOnly = false) {
    const distance = new Map([[start, 0]]);
    const queue = [start];
    for (const id of queue) {
        const edges = (reverse ? graph.incoming : graph.outgoing).get(id) || [];
        for (const edge of edges) {
            const next = reverse ? edge.source : edge.target;
            if (distance.has(next) || (certainOnly && edge.tentative)) continue;
            distance.set(next, distance.get(id) + 1);
            queue.push(next);
        }
    }
    return distance;
}

export function readLineage(graph, anchor, focused, allSources) {
    const sources = distances(graph, anchor, true);
    const direct = new Set(graph.incoming.get(anchor)?.map(e => e.source));
    const ranks = new Map([[anchor, 0]]);
    for (const [id, depth] of sources) {
        if (!focused || allSources || depth <= 1) ranks.set(id, -depth);
    }
    const links = graph.links.filter(e => ranks.has(e.source) && ranks.has(e.target)
        && (!focused || allSources || e.target === anchor));
    const outcomes = {confirmed: 0, pending: 0};
    const sourceCount = ranks.size - 1;
    if (focused) {
        const downstream = distances(graph, anchor, false);
        const certain = distances(graph, anchor, false, true);
        const directByTarget = new Map();
        for (const edge of graph.outgoing.get(anchor)) {
            if (!directByTarget.has(edge.target)) directByTarget.set(edge.target, []);
            directByTarget.get(edge.target).push(edge);
        }
        for (const [id, depth] of downstream) {
            if (!depth || !graph.byId.get(id).group) continue;
            if (graph.byId.get(id).group === '已确认') outcomes.confirmed++;
            else outcomes.pending++;
            if (!ranks.has(id)) ranks.set(id, 1);
            const directEdges = directByTarget.get(id);
            if (directEdges) {
                for (const edge of directEdges) if (!links.includes(edge)) links.push(edge);
            } else {
                links.push({source: anchor, target: id, label: '经 ' + ((certain.get(id) ?? depth) - 1) + ' 项',
                    indirect: true, tentative: !certain.has(id)});
            }
        }
    }
    // A direct shortcut to a finding must not put a supporting fact in the same
    // column as its parent. Use longest-path ranks for an acyclic result.
    const degree = new Map([...ranks.keys()].map(id => [id, 0]));
    const children = new Map([...ranks.keys()].map(id => [id, []]));
    for (const edge of links) {
        children.get(edge.source).push(edge.target);
        degree.set(edge.target, degree.get(edge.target) + 1);
    }
    const queue = [...degree].filter(([, n]) => !n).map(([id]) => id);
    const levels = new Map(queue.map(id => [id, 0]));
    for (const id of queue) {
        for (const child of children.get(id)) {
            levels.set(child, Math.max(levels.get(child) || 0, levels.get(id) + 1));
            degree.set(child, degree.get(child) - 1);
            if (!degree.get(child)) queue.push(child);
        }
    }
    const cyclic = queue.length !== ranks.size;
    const columns = new Map();
    for (const [id, rank] of cyclic ? ranks : levels) {
        if (!columns.has(rank)) columns.set(rank, []);
        columns.get(rank).push(graph.byId.get(id));
    }
    return {columns: [...columns].sort(([a], [b]) => a - b).map(([, col]) => col),
        links, size: ranks.size, cyclic, outcomes, sourceCount, moreSources: focused && sources.size > direct.size + 1};
}
