import assert from 'node:assert/strict';
import test from 'node:test';
import { foldDagRecords, groupDagRecords, layoutDag } from '../src/pages/graph/dagLayout.js';
import { makeLineage, readLineage } from '../src/pages/graph/lineage.js';

test('historical discovered_on links retain the originating asset in the results reader', () => {
    const nodes = [{id:'asset',type:'target'}, {id:'record',type:'finding'}, {id:'result',type:'vulnerability'}];
    const legacy = {source:'record',target:'asset',type:'discovered_on'};
    const graph = makeLineage(nodes,[legacy,{source:'record',target:'result',type:'links_vuln'}],true);
    const view = readLineage(graph,'result',false,false);
    const {boxes} = layoutDag(view.nodes,view.links);
    assert.ok(boxes.get('asset').x < boxes.get('record').x && boxes.get('record').x < boxes.get('result').x);
    assert.equal(legacy.source,'record');
});

test('feedback edges terminate and preserve both sources and all recorded link types', () => {
    const nodes = ['root','a','b','result','unrelated'].map(id => ({id,kind:id === 'result' ? 'finding' : 'fact'}));
    const edges = [['root','a'],['a','b'],['b','a'],['a','result'],['b','result']].map(([source,target]) => ({source,target}));
    const result = readLineage(makeLineage(nodes,edges), 'result', false, false);
    const {boxes,feedback} = layoutDag(result.nodes,result.links);
    assert.equal(feedback.size,1);
    assert.equal(boxes.size,4);
    for (const e of result.links) {
        if (!feedback.has(e)) assert.ok(boxes.get(e.source).x < boxes.get(e.target).x);
    }
    assert.equal(result.links.length,5);
});

test('project review status is independent of direct and indirect relationship confidence', () => {
    const nodes = ['s','f','p','x','unknown'].map(id => ({id,type:['p','x','unknown'].includes(id) ? 'vulnerability' : 'finding',
        confidence:'confirmed', vulnerability_status: {p:'open',x:'false_positive'}[id]}));
    const edges = [['s','f'],['f','p'],['f','x'],['s','unknown']].map(([source,target]) => ({source,target,confidence:source === 'f' ? 'tentative' : 'confirmed'}));
    const result = readLineage(makeLineage(nodes,edges,true), 's', true, false);
    assert.deepEqual(result.nodes.map(n => n.id), ['s','p']);
    assert.equal(result.nodes.find(n => n.id === 'p').group,'待确认');
    assert.deepEqual(result.links, [{source:'s',target:'p',label:'经 1 项',indirect:true,tentative:true}]);
});

test('folding identical evidence branches preserves endpoints, states and parallel link counts', () => {
    const source = Array.from({length:24},(_,i) => ({id:'n'+i,kind:'fact',state:i === 23 ? 'inferred' : 'observed'}));
    const nodes = [...source,{id:'root',kind:'goal'},{id:'v',kind:'finding',result:true}];
    const links = source.flatMap(n => [{source:'root',target:n.id,label:'产出'}, {source:n.id,target:'v',label:'支持',tentative:n.id === 'n22'}]);
    const groups = groupDagRecords(nodes,links);
    assert.equal(groups.length,1);
    assert.equal(groups[0].members.length,22);
    const folded = foldDagRecords(nodes,links,groups,new Set());
    assert.equal(folded.nodes.length,5);
    assert.equal(folded.links.find(e => e.target === groups[0].id).count,22);
    assert.equal(folded.links.find(e => e.source === groups[0].id).count,22);
    assert.deepEqual(foldDagRecords(nodes,links,groups,new Set([groups[0].id])),{nodes,links});
});
