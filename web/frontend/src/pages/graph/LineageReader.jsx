import { useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { Button } from '@douyinfe/semi-ui';
import { readLineage } from './lineage';
import './lineage.css';

function NodeButton({node, anchor, selectedId, kindLabel, onSelect, focus}) {
    return <button type="button" className="lineage-node" data-node-id={node.id} data-verdict={node.group || undefined}
        data-anchor={node.id === anchor} aria-pressed={node.id === selectedId} aria-label={node.title}
        onClick={e => { if (e.detail < 2) onSelect(node.id); }} onDoubleClick={() => focus(node.id)}>
        <small>{kindLabel(node.kind)}{node.status && ' · ' + (node.group === '待确认' && node.status !== '待确认' ? '待确认 · ' : '') + node.status}</small>
        <span dir="auto">{node.title}</span>
    </button>;
}

function Diagram({view, renderNode}) {
    const root = useRef(null);
    const marker = useId().replace(/:/g, '');
    const [paths, setPaths] = useState([]);
    const columnById = useMemo(() => new Map(view.columns.flatMap((column, i) => column.map(node => [node.id, i]))), [view]);
    const shortcuts = useMemo(() => new Map(view.links.filter(e => columnById.get(e.target) > columnById.get(e.source) + 1)
        .map((edge,i) => [edge, i % 4])), [view, columnById]);
    useLayoutEffect(() => {
        const el = root.current;
        const draw = () => {
            const box = el.getBoundingClientRect();
            const rects = new Map([...el.querySelectorAll('[data-node-id]')].map(n => [n.dataset.nodeId, n.getBoundingClientRect()]));
            const vertical = getComputedStyle(el).flexDirection === 'column';
            const parallel = new Map();
            setPaths(view.links.flatMap(edge => {
                const a = rects.get(edge.source), b = rects.get(edge.target);
                if (!a || !b) return [];
                const x = (vertical ? a.left + a.width / 2 : a.right) - box.left;
                const y = (vertical ? a.bottom : a.top + a.height / 2) - box.top;
                const endX = (vertical ? b.left + b.width / 2 : b.left - 2) - box.left;
                const endY = (vertical ? b.top - 2 : b.top + b.height / 2) - box.top;
                const mx = (x + endX) / 2, my = (y + endY) / 2;
                const lane = shortcuts.get(edge);
                if (lane !== undefined) {
                    const rail = 12 + lane * 18;
                    const points = vertical
                        ? [[x,y],[x,y+10],[rail,y+10],[rail,endY-12],[endX,endY-12],[endX,endY]]
                        : [[x,y],[x+12,y],[x+12,rail],[endX-12,rail],[endX-12,endY],[endX,endY]];
                    return [{edge, d:'M' + points.join(' L'), x:vertical ? (rail+endX)/2 : mx, y:vertical ? endY-16 : rail-3}];
                }
                const key = JSON.stringify([edge.source,edge.target]);
                const sibling = parallel.get(key) || 0;
                parallel.set(key, sibling + 1);
                const shift = Math.ceil(sibling/2) * (sibling % 2 ? 1 : -1) * 24;
                const controls = vertical ? [x+shift, my, endX+shift, my] : [mx, y+shift, mx, endY+shift];
                return [{edge, d: 'M' + [x,y] + ' C' + controls + ' ' + [endX,endY], x: mx + (vertical ? shift*.75 : 0),
                    y: my - 5 + (vertical ? 0 : shift*.75)}];
            }));
        };
        draw();
        const observer = new ResizeObserver(draw);
        observer.observe(el);
        for (const button of el.querySelectorAll('[data-node-id]')) observer.observe(button);
        return () => observer.disconnect();
    }, [view, shortcuts]);
    return <div className="lineage-scroll"><div className="lineage-diagram" ref={root}
        style={{'--lineage-rail': (shortcuts.size ? 25 + Math.min(4,shortcuts.size) * 18 : 0) + 'px'}}>
        <svg aria-hidden="true" className="lineage-wires"><defs><marker id={marker} viewBox="0 0 8 8" refX="7" refY="4"
            markerWidth="5" markerHeight="5" orient="auto"><path d="M0 0 L8 4 L0 8Z" fill="currentColor" /></marker></defs>
            {paths.map(({edge, d, x, y}, i) => <g key={i}>
                <path d={d} fill="none" stroke="currentColor" strokeWidth="2.25" strokeDasharray={edge.tentative ? '5 3' : undefined}
                    markerEnd={'url(#' + marker + ')'} />
                <text x={x} y={y} textAnchor="middle">{edge.label}</text>
                {edge.tentative && <text x={x} y={y + 14} textAnchor="middle">关系待核对</text>}
            </g>)}
        </svg>
        {view.columns.map((col, i) => <div className="lineage-column" key={i}>{col.map(renderNode)}</div>)}
    </div></div>;
}

export default function LineageReader({graph, secondaryKind, secondaryLabel, kindLabel, index = false,
    selectedId, onSelect, locate}) {
    const [kind, setKind] = useState('');
    const [targets, setTargets] = useState({});
    const [history, setHistory] = useState([]);
    const [expanded, setExpanded] = useState(false);
    const [asList, setAsList] = useState(null);
    const [indexTarget, setIndexTarget] = useState('');
    const [query, setQuery] = useState('');
    const root = useRef(null);
    const returnViews = useRef([]);
    const all = useMemo(() => {
        const order = node => node.group === '已确认' ? 0 : node.group === '待确认' ? 1 : 2;
        return [...graph.byId.values()].sort((a, b) => order(a) - order(b)
            || a.title.localeCompare(b.title, 'zh') || a.id.localeCompare(b.id));
    }, [graph]);
    const results = all.filter(n => n.result);
    const secondary = all.filter(n => n.kind === secondaryKind);
    const active = kind || (results.length || !secondary.length ? 'result' : secondaryKind);
    const choices = active === 'result' ? results : secondary;
    const target = targets[active];
    const chosen = choices.find(n => n.id === target) || choices[0];
    useEffect(() => {
        if (chosen && target !== chosen.id) setTargets(prev => ({...prev, [active]:chosen.id}));
        if (!kind && chosen) setKind(active);
    }, [active, chosen, kind, target]);
    const focusId = history.filter(id => graph.byId.has(id)).at(-1);
    const anchor = focusId || (index ? indexTarget : chosen?.id);
    const view = useMemo(() => anchor ? readLineage(graph, anchor, Boolean(focusId), expanded) : null, [graph, anchor, focusId, expanded]);
    const groups = useMemo(() => {
        const groups = new Map();
        const term = query.trim().toLowerCase();
        for (const node of all) {
            if (term && !(node.title + ' ' + node.id).toLowerCase().includes(term)) continue;
            if (!groups.has(node.kind)) groups.set(node.kind, []);
            groups.get(node.kind).push(node);
        }
        const rank = ([type]) => type === 'vulnerability' ? 0 : type === secondaryKind ? 1 : 2;
        return [...groups].sort((a,b) => rank(a) - rank(b) || a[0].localeCompare(b[0]));
    }, [all, query, secondaryKind]);

    const focus = id => {
        if (!graph.byId.has(id) || id === focusId) return;
        const scroller = root.current.querySelector('.lineage-scroll, .lineage-list');
        returnViews.current.push({trigger: document.activeElement, id, expanded, asList, top: scroller?.scrollTop, left: scroller?.scrollLeft});
        setHistory(prev => [...prev, id]); setExpanded(false); setAsList(null); onSelect('');
        requestAnimationFrame(() => root.current?.querySelector('.lineage-heading strong')?.focus({preventScroll:true}));
    };
    // External search and the saved assessment plan can locate any kind of node.
    const lastLocate = useRef(null);
    useLayoutEffect(() => {
        if (!locate || lastLocate.current === locate || !graph.byId.has(locate.id)) return;
        lastLocate.current = locate;
        returnViews.current = [];
        setHistory([locate.id]); setExpanded(false); setAsList(null);
    }, [locate, graph]);
    const back = () => {
        const prior = returnViews.current.pop();
        setHistory(h => h.slice(0,-1)); setExpanded(prior?.expanded || false); setAsList(prior?.asList ?? null); onSelect('');
        requestAnimationFrame(() => {
            const el = root.current;
            if (!el) return;
            el.querySelector('.lineage-scroll, .lineage-list')?.scrollTo(prior?.left || 0, prior?.top || 0);
            const node = [...el.querySelectorAll('.lineage-node')].find(n => n.dataset.nodeId === prior?.id);
            const control = prior?.trigger;
            if (control?.isConnected && control.getClientRects().length) control.focus({preventScroll:true});
            else (node || el.querySelector('summary, button'))?.focus({preventScroll:true});
        });
    };
    const reset = () => {
        returnViews.current = []; setHistory([]); setExpanded(false); setAsList(null); onSelect('');
    };
    const list = asList ?? (view?.cyclic || view?.size > 16 || view?.links.length > 22);
    const renderNode = node => <NodeButton key={node.id} {...{node, anchor, selectedId, kindLabel, onSelect, focus}} />;
    const shownIndex = index && !focusId && !indexTarget;
    const selected = graph.byId.get(selectedId);
    const showResult = () => {
        const id = selected.id;
        setKind('result');
        setTargets(prev => ({...prev, result:id}));
        if (index) setIndexTarget(id);
        reset();
    };
    return <section className="lineage-reader" ref={root} aria-label={index ? '关系索引' : '结果溯源'}>
        {!index && <div className="lineage-toolbar">
            <div role="group" aria-label="节点类型" className="lineage-filters">
                {[['result','漏洞',results.length],[secondaryKind,secondaryLabel,secondary.length]].map(([key,label,n]) =>
                    <Button key={key} size="small" aria-pressed={active === key} theme={active === key ? 'solid' : 'light'}
                        onClick={() => {setKind(key); reset();}}>{label} · {n}</Button>)}
            </div>
            {choices.length > 0 && <select aria-label={'选择' + (active === 'result' ? '漏洞' : secondaryLabel)}
                className="lineage-picker lineage-select" value={chosen.id} onChange={e => {
                    const id = e.target.value;
                    setTargets(prev => ({...prev, [active]:id}));
                    reset();
                }}>
                {choices.map(n => <option key={n.id} value={n.id}>{(n.status ? n.status + ' · ' : '') + n.title}</option>)}
            </select>}
        </div>}
        {index && <div hidden={!shownIndex} className="lineage-index">
            <input type="search" aria-label="筛选关系索引" placeholder="按标题或节点 ID 筛选" value={query} onChange={e => setQuery(e.target.value)} />
            {groups.map(([type, members], i) => <details key={type} open={query || i === 0 ? true : undefined}>
                <summary>{kindLabel(type)} · {members.length}</summary>
                <div className="lineage-index-list">{members.map(n =>
                    <button key={n.id} type="button" onClick={() => focus(n.id)}>{n.status && n.status + ' · '}{n.title}</button>)}</div>
            </details>)}
            {!groups.length && <p>没有匹配的节点</p>}
        </div>}
        {!shownIndex && (view ? <>
            <div className="lineage-heading"><strong tabIndex={-1}>{focusId ? '节点聚焦 · ' + graph.byId.get(focusId).title : active === 'result' ? '漏洞来源' : secondaryLabel + '来源'}</strong>
                <div>{focusId && <Button size="small" onClick={back}>返回上一视图</Button>}
                    {index && !focusId && indexTarget && <Button size="small" onClick={() => {setIndexTarget(''); reset();}}>返回关系索引</Button>}
                    {view.moreSources && <Button size="small" onClick={() => setExpanded(v => !v)}>{expanded ? '只看直接上游' : '展开全部上游'}</Button>}
                    {!view.cyclic && view.links.length > 0 && <Button size="small" theme="borderless" onClick={() => setAsList(!list)}>{list ? '查看路径图' : '查看关系清单'}</Button>}
                </div>
            </div>
            {list && view.links.length ? <div className="lineage-list" role="group" aria-label="关系清单">
                {view.links.map((edge,i) => <div className="lineage-row" key={i}>
                    {renderNode(graph.byId.get(edge.source))}
                    <span>{edge.label} →{edge.tentative && <small>关系待核对</small>}</span>
                    {renderNode(graph.byId.get(edge.target))}
                </div>)}
            </div> : <Diagram view={view} renderNode={renderNode} />}
            <div className="lineage-foot"><span aria-live="polite">{focusId
                ? '上游来源 ' + view.sourceCount + ' 项 · 下游已确认 ' + view.outcomes.confirmed + ' 项 · 待确认 ' + view.outcomes.pending + ' 项'
                : view.size + ' 个节点 · ' + view.links.length + ' 条关系'}
                {view.links.some(e => e.indirect) && '（含间接关联）'}</span>
                {selected ? <div className="lineage-filters">
                    {selected.result && (focusId || anchor !== selected.id) && <Button size="small" onClick={showResult}>查看漏洞来源</Button>}
                    {selected.id !== focusId && <Button size="small" onClick={() => focus(selected.id)}>聚焦此节点</Button>}
                </div> : <span>单击查看详情，双击聚焦</span>}</div>
        </> : <p>暂无{active === 'result' ? '可见漏洞' : secondaryLabel}记录</p>)}
    </section>;
}
