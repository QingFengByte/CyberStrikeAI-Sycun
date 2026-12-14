import { test, expect, ready, visit, label, ASSESSMENT, PROJECT, UI_PERMISSIONS } from './fixtures.mjs';

test('assessment coverage is readable from overview, acceptance and report', async ({ page, mockApi }) => {
    const base = `/api/deep-assessments/${ASSESSMENT.id}`;
    mockApi.respond('GET', `${base}/events`, { json: { events: [] } });
    mockApi.respond('GET', `${base}/acceptance`, { json: { rows: [] } });
    mockApi.respond('GET', `${base}/coverage`, { json: {
        records: [{ surface: '本地样本', risk_area: 'CWE-20', outcome: 'needs_follow_up' }],
        gaps: [{ surface: '本地样本', risk_area: 'CWE-20', kind: 'needs_follow_up' }],
        counts: { needs_follow_up: 1 },
        goals: [{ goal_id: 'goal', text: '核对本地已归档记录', risk_class: 'CWE-20' }],
        constraints: [{ constraint_id: 'boundary', kind: 'deny', text: '仅处理本地样本', origin: 'user' }]
    } });
    mockApi.respond('GET', `${base}/report`, { contentType: 'text/markdown', body: '## 覆盖账本与待补缺口\n\n本地样本 · CWE-20' });
    await page.goto(`/static/app/#/deep-assessments?id=${ASSESSMENT.id}`);
    const main = await ready(page);
    await expect(main.getByText('覆盖记录 1 条，待补缺口 1 项。')).toBeVisible();
    await expect(main.getByText('核对本地已归档记录')).toBeVisible();
    await expect(main.getByText('仅处理本地样本')).toBeVisible();
    await main.getByRole('button', { name: '查看覆盖与缺口' }).click();
    await expect(main.getByRole('gridcell', { name: '本地样本', exact: true })).toHaveCount(2);
    await expect(main.getByRole('gridcell', { name: '需要跟进', exact: true })).toBeVisible();
    await main.getByRole('tab', { name: label('deepAssessments.reportTab', '报告'), exact: true }).click();
    await expect(main.getByRole('heading', { name: '覆盖账本与待补缺口' })).toBeVisible();
    expect(mockApi.unexpected).toEqual([]);
    expect(mockApi.writes()).toEqual([]);
});

test('assessment questions keep follow-ups across tabs and pause only the selected intent', async ({ page, mockApi }) => {
    const base = `/api/deep-assessments/${ASSESSMENT.id}`;
    const step = { id: 'record', title: '核对记录', status: 'running' };
    const task = { ...ASSESSMENT, status: 'running', revision: 10, steps: [step] };
    mockApi.respond('GET', base, { json: { task } });
    mockApi.respond('GET', `${base}/events`, { json: { events: [] } });
    mockApi.respond('GET', `${base}/intents`, { json: { intents: [step], total: 1 } });
    mockApi.respond('POST', `${base}/question`, { json: { answer: '记录正在核对中。', updated_at: task.updated_at } });
    mockApi.respond('POST', `${base}/control/intent-pause`, { json: {} });
    await page.goto(`/static/app/#/deep-assessments?id=${task.id}`);
    const main = await ready(page);
    await main.getByRole('button', { name: '测评问答' }).click();
    const drawer = page.getByRole('dialog', { name: '测评问答' });
    const ask = async question => {
        await drawer.getByRole('textbox').fill(question);
        await drawer.getByRole('button', { name: '发送' }).click();
    };
    await ask('当前进度？');
    await expect(drawer.getByRole('log')).toContainText('记录正在核对中。');
    await page.keyboard.press('Escape');
    await main.getByRole('tab', { name: '意图', exact: true }).click();
    await main.getByRole('button', { name: '测评问答' }).click();
    await expect(drawer.getByRole('log')).toContainText('当前进度？');
    await ask('这一步结束了吗？');
    await expect(drawer.getByRole('log')).toContainText('这一步结束了吗？');
    const questions = mockApi.calls('POST', `${base}/question`);
    expect(questions[1].body.history).toEqual([{ question: '当前进度？', answer: '记录正在核对中。' }]);
    await page.keyboard.press('Escape');
    await main.getByText(step.title, { exact: true }).click();
    await page.getByRole('dialog').getByRole('button', { name: '暂停此方向' }).click();
    await expect(page.getByRole('dialog')).toHaveCount(0);
    expect(mockApi.writes().map(call => call.path)).toEqual([`${base}/question`, `${base}/question`, `${base}/control/intent-pause`]);
    expect(mockApi.writes()[2].body).toEqual({ step_id: step.id, revision: 10 });
    expect(mockApi.unexpected).toEqual([]);
});

test.describe('project asset entry', () => {
    test.use({ appPermissions: [...UI_PERMISSIONS, 'asset:write'] });
    test('registers a manual asset in the open project without leaving the page', async ({ page, mockApi }) => {
        mockApi.respond('POST', '/api/assets/import', { json: { created: 1 } });
        const main = await visit(page, 'projects');
        const url = page.url();
        await main.getByRole('button', { name: label('assets.addAsset'), exact: true }).click();
        const drawer = page.getByRole('dialog', { name: label('assets.addAssetTitle') });
        await expect(drawer.getByRole('combobox')).toHaveText(PROJECT.name);
        await drawer.getByRole('textbox').fill('inventory.example.test');
        await drawer.getByRole('button', { name: label('assets.addAssetAction') }).click();
        await expect(drawer).toHaveCount(0);
        expect(page.url()).toBe(url);
        expect(mockApi.writes()).toHaveLength(1);
        expect(mockApi.writes()[0].body.assets).toEqual([expect.objectContaining({ project_id: PROJECT.id, domain: 'inventory.example.test' })]);
        expect(mockApi.unexpected).toEqual([]);
    });
});

test('mobile assessment questions preserve a failed draft and finish while the drawer is closed', async ({ page, mockApi }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    const base = `/api/deep-assessments/${ASSESSMENT.id}`;
    mockApi.respond('GET', `${base}/events`, { json: { events: [] } });
    mockApi.respond('POST', `${base}/question`, { status: 502, json: { error: '模型暂不可用' } });
    await page.goto(`/static/app/#/deep-assessments?id=${ASSESSMENT.id}`);
    const main = await ready(page);
    const open = main.getByRole('button', { name: '测评问答' });
    const drawer = page.getByRole('dialog', { name: '测评问答' });
    const question = '现在到哪一步了？';
    await open.click();
    await drawer.getByRole('textbox').fill(question);
    await drawer.getByRole('button', { name: '发送' }).click();
    await expect(drawer.getByText('模型暂不可用', { exact: true })).toBeVisible();
    await expect(drawer.getByRole('textbox')).toHaveValue(question);
    let finish;
    const pending = new Promise(resolve => { finish = resolve; });
    mockApi.respond('POST', `${base}/question`, async () => {
        await pending;
        return { json: { answer: '任务处于草稿状态。', updated_at: ASSESSMENT.updated_at } };
    });
    try {
        await drawer.getByRole('button', { name: '发送' }).click();
        await expect(drawer.getByText('正在读取进展并生成回答…')).toBeVisible();
        await page.keyboard.press('Escape');
        await expect(drawer).toHaveCount(0);
    } finally {
        finish();
    }
    await open.click();
    await expect(drawer.getByRole('log')).toContainText('任务处于草稿状态。');
    expect(mockApi.writes().map(call => call.path)).toEqual([`${base}/question`, `${base}/question`]);
});

test('waiting_progress deadlock banner explains blocked prerequisites and supports one-click and per-intent unblock', async ({ page, mockApi }) => {
    const base = `/api/deep-assessments/${ASSESSMENT.id}`;
    const steps = [
        { id: 's94', title: '探测前置接口', status: 'blocked', attempts: 3, summary: '已落库 fact:4d4f8356 后停滞' },
        { id: 's95', title: '离线复现校验', status: 'completed', attempts: 1, summary: '完成' },
        { id: 's99', title: '汇总复现证据链', status: 'pending', depends_on: ['s94', 's95'] },
        { id: 's100', title: '终稿文本收口', status: 'pending', depends_on: ['s99'] }
    ];
    let currentTask = {
        ...ASSESSMENT,
        status: 'waiting_progress',
        revision: 12,
        summary: '仍有受阻方向或依赖缺口，待补充线索或调整意图状态后继续。',
        steps
    };
    mockApi.respond('GET', base, () => ({ json: { task: currentTask } }));
    mockApi.respond('GET', `${base}/events`, { json: { events: [] } });
    mockApi.respond('GET', `${base}/intents`, (_entry, url) => {
        const filter = url.searchParams.get('status') || '';
        const list = filter ? currentTask.steps.filter(s => s.status === filter) : currentTask.steps;
        const counts = {};
        currentTask.steps.forEach(s => { counts[s.status] = (counts[s.status] || 0) + 1; });
        return { json: { intents: list, counts, total: list.length } };
    });
    mockApi.respond('POST', `${base}/control/intent-unblock`, () => {
        currentTask = {
            ...currentTask,
            revision: 13,
            steps: currentTask.steps.map(s => (s.id === 's99' ? { ...s, depends_on: ['s95'] } : s))
        };
        return { json: { task: currentTask } };
    });
    mockApi.respond('POST', `${base}/control/resolve-deadlock`, () => {
        currentTask = {
            ...currentTask,
            status: 'running',
            revision: 14,
            steps: currentTask.steps.map(s => (s.id === 's94' ? { ...s, status: 'retired' } : s))
        };
        return { json: { task: currentTask, rebound: [], retired: ['s94'] } };
    });

    await page.goto(`/static/app/#/deep-assessments?id=${currentTask.id}`);
    const main = await ready(page);

    await expect(main.getByText(/待执行意图 s99（等待 s94:受阻）/)).toBeVisible();
    await expect(main.getByRole('button', { name: '一键解除阻塞并继续' })).toBeVisible();

    await main.getByRole('button', { name: '查看受阻意图' }).click();
    await expect(main.getByText('前置受阻: s94')).toBeVisible();

    await main.getByText('汇总复现证据链', { exact: true }).click();
    const drawer = page.getByRole('dialog');
    await expect(drawer.getByText('s94 · 受阻')).toBeVisible();
    await drawer.getByRole('button', { name: '解除受阻前置' }).click();
    await expect(drawer).toHaveCount(0);

    await main.getByRole('button', { name: '一键解除阻塞并继续' }).click();
    expect(mockApi.writes().map(call => call.path)).toEqual([
        `${base}/control/intent-unblock`,
        `${base}/control/resolve-deadlock`
    ]);
    expect(mockApi.writes()[0].body).toEqual({ revision: 12, step_id: 's99' });
    expect(mockApi.writes()[1].body).toEqual({ revision: 13 });
    expect(mockApi.unexpected).toEqual([]);
});
