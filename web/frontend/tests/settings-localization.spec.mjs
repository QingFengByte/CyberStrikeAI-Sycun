import { test, expect, ready, UI_PERMISSIONS } from './fixtures.mjs';

const currentRepo = 'https://example.test/team/current.git';
const newRepo = 'https://example.test/team/mirror.git';
const defaultRepo = 'https://example.test/default/project.git';

function updateSource(repo) {
    return { repo, configured: Boolean(repo), branch: '', branchConfigured: false, defaultRepo };
}

function mockUpdateStatus(mockApi) {
    mockApi.respond('GET', '/api/system/update', { json: {
        status: { installed: true, buildPending: false, localChanges: [], blockingChanges: [] },
        source: updateSource(currentRepo)
    } });
}

test.describe('model probe localization', () => {
    test.use({ appPermissions: [...UI_PERMISSIONS, 'config:write'] });

    test('Chinese field names and probe diagnostics retain their meaning when the language changes', async ({ page, mockApi }) => {
        mockApi.respond('GET', '/api/config', { json: {
            ai: { default_channel: 'fixture-channel', channels: {
                'fixture-channel': {
                    provider: 'openai_compatible', base_url: 'https://example.test/models',
                    model: 'fixture-model', api_key: '********', max_total_tokens: 100000
                }
            } },
            vision: { model: 'fixture-vision' }, tools: []
        } });
        mockApi.respond('POST', '/api/config/test-openai', { json: {
            success: true, model: 'fixture-model', latency_ms: 961,
            context_backend: 'openai_compatible', context_window: 65536,
            context_warnings: ['configured_budget_exceeds_context_window']
        } });
        mockApi.respond('POST', '/api/config/test-vision', { json: {
            success: true, model: 'fixture-vision', latency_ms: 994
        } });
        await page.goto('/static/app/#/settings?section=models');
        const main = await ready(page);
        const probe = main.locator('.cs-section-card').filter({ has: page.locator('.settings-probe-form') });
        const vision = main.locator('.settings-vision-panel');
        await expect(probe.getByLabel('API 地址', { exact: true }).first()).toHaveValue('https://example.test/models');
        await expect(probe.getByText('最大输出令牌数', { exact: true })).toBeVisible();
        await probe.getByRole('button', { name: '测试连接', exact: true }).click();
        await vision.getByRole('button', { name: '测试视觉模型', exact: true }).click();
        await expect(probe.getByRole('cell', { name: /响应耗时.*961 毫秒/ })).toBeVisible();
        await expect(probe.getByText('连接成功', { exact: true })).toHaveCount(1);
        await expect(vision.getByText('连接成功', { exact: true })).toHaveCount(1);
        await expect(probe.getByText('961 毫秒', { exact: true })).toBeVisible();
        await expect(vision.getByText('994 毫秒', { exact: true })).toBeVisible();
        await expect(probe.getByText('填写的预算超过模型窗口，运行时会自动收紧', { exact: true })).toBeVisible();
        await expect(probe.getByText(/context_warnings|configured_budget_exceeds_context_window|latency_ms/)).toHaveCount(0);
        expect(mockApi.calls('POST', '/api/config/test-openai')[0].body).toMatchObject({
            provider: 'openai_compatible', base_url: 'https://example.test/models',
            model: 'fixture-model', api_key: '********', max_total_tokens: 100000
        });

        await page.getByRole('button', { name: 'zh-CN', exact: true }).click();
        await page.getByText('English', { exact: true }).click();
        await expect(probe.getByRole('cell', { name: /Response latency.*961 ms/ })).toBeVisible();
        await expect(probe.getByText('961 ms', { exact: true })).toBeVisible();
        await expect(probe.getByText('Context notices', { exact: true })).toBeVisible();
        await expect(probe.getByText('Configured budget exceeds the model window; it will be clamped at runtime', { exact: true })).toBeVisible();
    });
});

test.describe('update source management', () => {
    test.use({ appPermissions: [...UI_PERMISSIONS, 'update:apply'] });

    test('save errors keep the draft and clearing the address restores the default without running an update', async ({ page, mockApi }) => {
        mockUpdateStatus(mockApi);
        await page.goto('/static/app/#/settings?section=update');
        const main = await ready(page);
        const address = main.getByRole('textbox', { name: '更新源仓库地址' });
        await expect(address).toHaveValue(currentRepo);
        await expect(main.getByText('待编译', { exact: false }).first()).toBeVisible();
        const save = main.getByRole('button', { name: '保存更新源', exact: true });
        await expect(save).toBeDisabled();

        const proxyInput = main.getByRole('textbox', { name: '更新代理（留空 = 跟随系统环境）' });
        await expect(proxyInput).toHaveValue('');
        await expect(main.getByText('正式版（稳定标签）', { exact: true })).toBeVisible();
        await expect(main.getByRole('button', { name: '获取远端分支', exact: true })).toHaveCount(0);

        await address.fill(' ' + newRepo + ' ');
        await proxyInput.fill(' http://192.168.1.2:7890 ');
        await main.locator('.semi-select').first().click();
        await page.locator('.semi-select-option', { hasText: 'Beta 版 — 随时跟随开发者最新分支提交' }).click();
        await expect(main.getByRole('button', { name: '获取远端分支', exact: true })).toBeVisible();

        mockApi.fail('POST', '/api/system/update/source', '示例地址暂时无法保存');
        await save.click();
        await expect(main.getByText('示例地址暂时无法保存', { exact: true })).toBeVisible();
        await expect(address).toHaveValue(' ' + newRepo + ' ');
        await expect(proxyInput).toHaveValue(' http://192.168.1.2:7890 ');

        mockApi.respond('POST', '/api/system/update/source', { json: {
            source: { ...updateSource(newRepo), channel: 'beta', channelConfigured: true, proxy: 'http://192.168.1.2:7890', proxyConfigured: true }
        } });
        await save.click();
        await expect(address).toHaveValue(newRepo);
        await expect(proxyInput).toHaveValue('http://192.168.1.2:7890');
        await expect(main.getByText(newRepo, { exact: true })).toBeVisible();
        await expect(main.getByText('Beta 版（开发提交）', { exact: true })).toBeVisible();
        await expect(main.getByText('http://192.168.1.2:7890', { exact: true })).toBeVisible();

        mockApi.respond('GET', '/api/system/update/branches', { json: {
            repo: newRepo, defaultBranch: 'main', branches: ['main', 'dev']
        } });
        await main.getByRole('button', { name: '获取远端分支', exact: true }).click();
        expect(mockApi.calls('GET', '/api/system/update/branches')[0].query).toContain('proxy=http%3A%2F%2F192.168.1.2%3A7890');

        await address.clear();
        await proxyInput.clear();
        await main.locator('.semi-select').first().click();
        await page.locator('.semi-select-option', { hasText: '正式版 — 仅更新已打 vX.Y.Z 标签的稳定版本（默认）' }).click();
        await expect(main.getByRole('button', { name: '获取远端分支', exact: true })).toHaveCount(0);
        mockApi.respond('POST', '/api/system/update/source', { json: {
            source: { ...updateSource(''), channel: 'stable' }
        } });
        await save.click();
        await expect(main.getByText(defaultRepo, { exact: true })).toBeVisible();
        await expect(main.getByText('正式版（稳定标签）', { exact: true })).toBeVisible();
        await expect(main.getByText('跟随系统环境', { exact: true })).toBeVisible();
        await expect(save).toBeDisabled();
        expect(mockApi.writes().map(({ path, body }) => [path, body])).toEqual([
            ['/api/system/update/source', { repo: newRepo, channel: 'beta', branch: '', proxy: 'http://192.168.1.2:7890' }],
            ['/api/system/update/source', { repo: newRepo, channel: 'beta', branch: '', proxy: 'http://192.168.1.2:7890' }],
            ['/api/system/update/source', { repo: '', channel: 'stable', branch: '', proxy: '' }]
        ]);
    });
});

test('update viewers can read the source and see the server configuration location', async ({ page, mockApi }) => {
    mockUpdateStatus(mockApi);
    await page.goto('/static/app/#/settings?section=update');
    const main = await ready(page);
    const address = main.getByRole('textbox', { name: '更新源仓库地址' });
    await expect(address).toHaveValue(currentRepo);
    await expect(address).toHaveAttribute('readonly', '');
    await expect(main.getByRole('button', { name: '保存更新源', exact: true })).toHaveCount(0);
    await expect(main.getByText(/配置文件中修改 update\.repo/)).toBeVisible();
    expect(mockApi.writes()).toEqual([]);
});
