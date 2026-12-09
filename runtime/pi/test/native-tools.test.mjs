import test from 'node:test';
import assert from 'node:assert/strict';
import { nativeHostTool } from '../dist/native-tools.js';
import { createProviderDiagnostics } from '../dist/diagnostics.js';

test('Pi native read and edit delegate IO through host and preserve CAS', async () => {
    let content = Buffer.from('alpha\nbeta\n'); const calls = [];
    const host = name => ({ name, label:name,description:name,parameters:{type:'object'}, execute:async(_id,args)=>{
        calls.push(args);
        if(args._pi_operation==='stat')return {content:[],structuredContent:{exists:true,is_directory:false}};
        if(args._pi_operation==='read_chunk')return {content:[],structuredContent:{base64:content.toString('base64'),eof:true,version:'fixture'}};
        if(args._pi_operation==='read')return {content:[],structuredContent:{base64:content.toString('base64')}};
        if(args._pi_operation==='write'){assert.match(args._expected_sha256,/^[a-f0-9]{64}$/);content=Buffer.from(args.content);return {content:[{type:'text',text:'saved'}]};}
        throw new Error('unexpected operation');
    }});
    const read = nativeHostTool(host('read_file'),'/workspace');
    const result = await read.execute('r',{path:'note.txt',offset:2,limit:1},undefined,undefined,{});
    assert.match(result.content[0].text,/beta/);assert.doesNotMatch(result.content[0].text,/alpha/);
    const edit = nativeHostTool(host('edit_file'),'/workspace');
    await edit.execute('e',{path:'note.txt',edits:[{oldText:'beta',newText:'gamma'}]},undefined,undefined,{});
    assert.equal(content.toString(),'alpha\ngamma\n');assert.ok(calls.every(c=>c.path==='/workspace/note.txt'));
});

test('native provider diagnostics retain retries and redact configured credentials',async()=>{
    const records=[];const d=createProviderDiagnostics(4096,['fixture-secret'],async r=>records.push(r));
    await d.payload({messages:[{content:'fixture-secret'}]},{baseUrl:'https://example.com/v1',id:'fixture'});
    await d.response({status:429,headers:{'x-request-id':'first'}});
    await d.response({status:200,headers:{'x-request-id':'second'}});
    d.event({type:'content_block_delta',text:'answer'});await d.flush();
    assert.equal(records.length,2);assert.equal(records[0].status,429);assert.equal(records[1].status,200);
    assert.doesNotMatch(JSON.stringify(records),/fixture-secret/);assert.match(records[1].response_text,/content_block_delta/);
    assert.equal(records[1].format,'pi_native_provider_events');
});
