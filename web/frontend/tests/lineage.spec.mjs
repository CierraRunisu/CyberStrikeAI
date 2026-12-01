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
        await expect(node('yes')).toBeVisible();
        await expect(node('review')).toBeVisible();
        await expect(node('root')).toBeVisible();
        await expect(node('pending')).toHaveCount(0);
        await expect(reader.locator('.lineage-node')).toHaveCount(4);
        await node('check').dblclick();
        await expect(node('pending')).toBeVisible();
        await expect(node('review')).toHaveCount(0);
        await expect(node('no')).toHaveCount(0);
        await expect(reader.locator('svg').getByText('经 1 项')).toBeVisible();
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
            const search = main.getByRole('searchbox',{name:'筛选关系索引'});
            await search.fill('独立记录 199');
            await main.getByRole('button',{name:'独立记录 199',exact:true}).click();
            await expect(node('note199')).toBeVisible();
            await reader.getByRole('button',{name:'返回上一视图'}).click();
            await expect(search).toHaveValue('独立记录 199');
        }
        expect(mockApi.writes()).toEqual([]);
    });
}
