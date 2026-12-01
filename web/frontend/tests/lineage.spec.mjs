import { test, expect, PROJECT, ASSESSMENT, ready } from './fixtures.mjs';

for (const project of [false, true]) {
    const name = project ? 'project' : 'assessment';
    test(name + ' lineage: sources, multihop outcomes, details, filters and return', async ({ page, mockApi }, testInfo) => {
        const path = project ? '/api/projects/' + PROJECT.id : '/api/deep-assessments/' + ASSESSMENT.id;
        const route = project ? '/projects?id=' + PROJECT.id : '/deep-assessments?id=' + ASSESSMENT.id;
        const values = [
            ['root', 'goal', '订单门户'],
            ['check', 'step', '核对订单导出样本中的完整字段清单'],
            ['review', 'step', '独立审阅归档样本'],
            ['fact', 'fact', '历史模板中的字段映射'],
            ['yes', 'finding', '导出字段中保存了完整号码', 'confirmed'],
            ['pending', 'finding', '历史报表可能保留完整号码', project ? 'open' : 'reported'],
            ['no', 'finding', '已否定的旧报告', project ? 'false_positive' : 'refuted']
        ];
        const kinds = {goal:'target', step:'finding', fact:'note', finding:'vulnerability'};
        const nodes = values.map(([id,kind,title,state]) => project
            ? {id,type:kinds[kind],fact_key:id,summary:title,vulnerability_status:state,confidence:'tentative'}
            : {id,kind,title,state});
        for (let i = 0; i < 200; i++) nodes.push(project
            ? {id:'note'+i,type:'note',summary:'独立记录 '+i} : {id:'note'+i,kind:'fact',title:'独立记录 '+i});
        const edges = [
            ['root','check','plans'],['root','review','plans'],['review','yes','reviews'],['check','yes','produces'],
            ['check','fact','produces'],['fact','pending','supports'],['check','no','produces']
        ].map(([source,target,relation]) => ({source,target,relation,type:relation,confidence:source === 'fact' ? 'tentative' : 'confirmed'}));
        mockApi.respond('GET', path + (project ? '/fact-graph' : '/graph'), {json:{nodes,edges}});
        if (!project) {
            mockApi.respond('GET', path + '/events', {json:{events:[]}});
            mockApi.respond('GET', path + '/graph/node', (_, url) => ({
                json:{node:{...nodes.find(n => n.id === url.searchParams.get('node_id')),body:'供审阅的归档原文'}}
            }));
        }
        await page.goto('/static/app/#' + route + '&tab=graph');
        const main = await ready(page);
        const reader = main.locator('.lineage-reader');
        const node = id => reader.locator('[data-node-id="' + id + '"]');
        if (!project) {
            await expect(reader.locator('[data-group]')).toHaveCount(1);
            await reader.getByRole('button',{name:'展开全部分组'}).click();
            await expect(reader.locator('.lineage-node')).toHaveCount(nodes.length);
            await expect(reader.locator('[data-link-source]')).toHaveCount(edges.length);
            await reader.getByRole('button',{name:/漏洞 · 3/}).click();
        }
        await expect(node('yes')).toBeVisible();
        await expect(node('review')).toBeVisible();
        await expect(node('root')).toBeVisible();
        await expect(node('pending')).toHaveCount(0);
        await expect(reader.locator('.lineage-node')).toHaveCount(4);
        await reader.screenshot({path:testInfo.outputPath(name+'-dag-desktop.png')});
        await node('check').dblclick();
        await expect(node('pending')).toBeVisible();
        await expect(node('review')).toHaveCount(0);
        await expect(node('no')).toHaveCount(0);
        await expect(reader.locator('.dag-wires text').filter({hasText:'经 1 项'})).toBeVisible();
        await node('pending').click();
        await reader.getByRole('button',{name:'查看漏洞来源'}).click();
        await expect(reader.getByRole('combobox',{name:'选择漏洞'})).toHaveValue('pending');
        await expect(node('fact')).toBeVisible();
        await expect(node('root')).toBeVisible();
        await reader.getByRole('button',{name:project ? /项目发现 ·/ : /探索意图 ·/}).click();
        await reader.getByRole('button',{name:/漏洞 · 3/}).click();
        await expect(reader.getByRole('combobox',{name:'选择漏洞'})).toHaveValue('pending');
        await reader.getByRole('combobox',{name:'选择漏洞'}).selectOption('yes');
        await node('check').dblclick();
        await reader.getByRole('button', {name:'返回上一视图'}).click();
        await expect(node('review')).toBeVisible();
        await page.setViewportSize({width:390,height:844});
        await node('check').click();
        if (!project) await expect(main.getByText('供审阅的归档原文')).toBeVisible();
        await reader.getByRole('button',{name:'聚焦此节点'}).click();
        await expect(node('pending')).toBeVisible();
        expect(await reader.evaluate(el=>el.scrollWidth <= el.clientWidth + 1)).toBe(true);
        await reader.screenshot({path:testInfo.outputPath(name+'-focus-mobile.png')});
        await reader.getByRole('button',{name:project ? /项目发现 ·/ : /探索意图 ·/}).click();
        await expect(reader.getByRole('button',{name:project ? /项目发现 ·/ : /探索意图 ·/})).toHaveAttribute('aria-pressed','true');
        if (project) {
            await main.getByRole('combobox',{name:'关系范围'}).selectOption('full');
            await reader.getByRole('button',{name:'展开全部分组'}).click();
            await expect(reader.locator('.lineage-node')).toHaveCount(nodes.length);
            await expect(reader.locator('[data-link-source]')).toHaveCount(edges.length);
            const search = main.getByRole('textbox',{name:'搜索节点'});
            await search.fill('独立记录 199');
            await main.getByRole('button',{name:/独立记录 199/}).filter({has:page.locator('code')}).click();
            await expect(reader.locator('.lineage-node')).toHaveCount(1);
            await expect(node('note199')).toBeVisible();
            await reader.getByRole('button',{name:'返回上一视图'}).click();
            await expect(reader.locator('.lineage-node')).toHaveCount(nodes.length);
        }
        expect(mockApi.writes()).toEqual([]);
    });
}

test('assessment DAG keeps dense paths and feedback edges on a movable canvas', async ({page,mockApi},testInfo) => {
    const path = '/api/deep-assessments/' + ASSESSMENT.id;
    const facts = Array.from({length:28},(_,i) => ({id:'f'+i,kind:'fact',title:'归档证据 '+i}));
    const nodes = [{id:'root',kind:'goal',title:'数据导出复核'}, {id:'step',kind:'step',title:'检查留存样本'},
        ...facts,{id:'v',kind:'finding',state:'confirmed',title:'导出样本保留完整号码'}];
    const edges = [{source:'root',target:'step',relation:'plans'},...facts.flatMap(f => [
        {source:'step',target:f.id,relation:'produces'}, {source:f.id,target:'v',relation:'supports'}
    ]),{source:'f0',target:'step',relation:'informs'}];
    mockApi.respond('GET',path+'/graph',{json:{nodes,edges}});
    mockApi.respond('GET',path+'/events',{json:{events:[]}});
    mockApi.respond('GET',path+'/graph/node',(_,url) => ({json:{node:nodes.find(n => n.id === url.searchParams.get('node_id'))}}));
    await page.goto('/static/app/#/deep-assessments?id='+ASSESSMENT.id+'&tab=graph');
    const reader = (await ready(page)).locator('.lineage-reader');
    const canvas = reader.getByRole('group',{name:'关系路径画布'});
    await reader.getByRole('button',{name:/漏洞 · 1/}).click();
    await expect(canvas.locator('[data-node-id]')).toHaveCount(nodes.length);
    await expect(canvas.locator('[data-link-source]')).toHaveCount(edges.length);
    const zoomText = canvas.getByLabel('图谱缩放比例');
    const percent = () => zoomText.evaluate(el => parseInt(el.textContent,10));
    const start = await percent();
    await canvas.getByRole('button',{name:'放大图谱'}).click();
    expect(await percent()).toBeGreaterThan(start);
    await canvas.getByRole('button',{name:'适应全图'}).click();
    expect(await percent()).toBeLessThan(start);
    await canvas.getByRole('button',{name:'可读大小'}).click();
    const world = canvas.locator('.dag-world');
    const transform = () => world.evaluate(el => el.style.transform);
    await canvas.scrollIntoViewIfNeeded();
    const box = await canvas.boundingBox();
    const before = await transform();
    await page.mouse.move(box.x+6,box.y+8);
    await page.mouse.down();
    await page.mouse.move(box.x+42,box.y+38,{steps:5});
    await page.mouse.up();
    await expect.poll(transform).not.toBe(before);
    const panned = await transform();
    const result = canvas.locator('[data-node-id="v"]');
    const card = await result.boundingBox();
    const edge = canvas.locator('[data-link-source="f0"][data-link-target="v"] path');
    const beforeDrag = await edge.getAttribute('d');
    await page.mouse.move(card.x+card.width/2,card.y+card.height/2);
    await page.mouse.down();
    await page.mouse.move(card.x+card.width/2-30,card.y+card.height/2+20,{steps:4});
    await page.mouse.up();
    await expect(edge).not.toHaveAttribute('d',beforeDrag);
    await expect(reader.getByRole('button',{name:'聚焦此节点'})).toHaveCount(0);
    await result.dblclick();
    await reader.getByRole('button',{name:'返回上一视图'}).click();
    await expect.poll(transform).toBe(panned);
    await expect(edge).not.toHaveAttribute('d',beforeDrag);
    await canvas.getByRole('button',{name:'全图导航'}).click({position:{x:60,y:14}});
    await expect.poll(transform).not.toBe(panned);
    await canvas.getByRole('button',{name:'可读大小'}).click();
    await reader.screenshot({path:testInfo.outputPath('assessment-dense-dag.png')});
    expect(mockApi.writes()).toEqual([]);
});

test('deep assessment attack surface opens as an asset DAG with real asset details', async ({page,mockApi}, testInfo) => {
    const path = '/api/deep-assessments/' + ASSESSMENT.id;
    const asset = {id:'archive',host:'archive.example',port:443,protocol:'https'};
    const nodes = [['domain','domain','example'],['sub','subdomain','archive.example'],['service','service','归档服务'],['endpoint','endpoint','GET /reports']];
    const edges = [['domain','sub','contains'],['sub','service','exposes'],['service','endpoint','contains']];
    mockApi.respond('GET',path+'/assets',(_,url) => ({json:url.searchParams.has('asset_id') ? {endpoints:[]} : {
        assets:[asset],total:1,nodes:nodes.map(([id,kind,title]) => ({id,kind,title,asset_ids:[asset.id]})),
        edges:edges.map(([source,target,relation]) => ({source,target,relation}))
    }}));
    mockApi.respond('GET',path+'/surface-items',{json:{items:[]}});
    mockApi.respond('GET',path+'/events',{json:{events:[]}});
    await page.goto('/static/app/#/deep-assessments?id='+ASSESSMENT.id+'&tab=assets');
    const main = await ready(page);
    const canvas = main.getByRole('group',{name:'资产关系画布'});
    await expect(canvas.locator('[data-node-id]')).toHaveCount(4);
    await expect(canvas.locator('[data-link-source]')).toHaveCount(3);
    await canvas.screenshot({path:testInfo.outputPath('attack-surface-dag.png')});
    const service = canvas.getByRole('button',{name:'归档服务'});
    await service.dblclick();
    await expect(canvas.locator('[data-node-id]')).toHaveCount(3);
    await main.getByRole('button',{name:'返回本页全图'}).click();
    await service.click();
    await main.getByRole('button',{name:'资产详情 · archive.example:443'}).click();
    await expect(page.getByRole('dialog',{name:'资产详情'})).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(page.getByRole('dialog',{name:'资产详情'})).toHaveCount(0);
    await main.getByRole('button',{name:'资产明细',exact:true}).click();
    await expect(canvas).toHaveCount(0);
    await expect(main.getByText(asset.host,{exact:true})).toBeVisible();
    expect(mockApi.writes()).toEqual([]);
});
