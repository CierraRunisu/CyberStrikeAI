import assert from 'node:assert/strict';
import test from 'node:test';
import { makeLineage, readLineage } from '../src/pages/graph/lineage.js';

test('historical discovered_on links retain the originating asset in the results reader', () => {
    const nodes = [{id:'asset',type:'target'}, {id:'record',type:'finding'}, {id:'result',type:'vulnerability'}];
    const legacy = {source:'record',target:'asset',type:'discovered_on'};
    const graph = makeLineage(nodes,[legacy,{source:'record',target:'result',type:'links_vuln'}],true);
    assert.deepEqual(readLineage(graph,'result',false,false).columns.map(col => col[0].id),['asset','record','result']);
    assert.equal(legacy.source,'record');
});

test('feedback edges terminate and preserve both sources and all recorded link types', () => {
    const nodes = ['root','a','b','result','unrelated'].map(id => ({id,kind:id === 'result' ? 'finding' : 'fact'}));
    const edges = [['root','a'],['a','b'],['b','a'],['a','result'],['b','result']].map(([source,target]) => ({source,target}));
    const result = readLineage(makeLineage(nodes,edges), 'result', false, false);
    assert.equal(result.cyclic,true);
    assert.equal(result.size,4);
    assert.equal(result.links.length,5);
});

test('project review status is independent of direct and indirect relationship confidence', () => {
    const nodes = ['s','f','p','x','unknown'].map(id => ({id,type:['p','x','unknown'].includes(id) ? 'vulnerability' : 'finding',
        confidence:'confirmed', vulnerability_status: {p:'open',x:'false_positive'}[id]}));
    const edges = [['s','f'],['f','p'],['f','x'],['s','unknown']].map(([source,target]) => ({source,target,confidence:source === 'f' ? 'tentative' : 'confirmed'}));
    const result = readLineage(makeLineage(nodes,edges,true), 's', true, false);
    assert.deepEqual(result.columns.flat().map(n => n.id), ['s','p']);
    assert.equal(result.columns[1][0].group,'待确认');
    assert.deepEqual(result.links, [{source:'s',target:'p',label:'经 1 项',indirect:true,tentative:true}]);
});
