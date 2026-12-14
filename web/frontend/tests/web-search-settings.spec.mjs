import { test, expect, visit, UI_PERMISSIONS } from './fixtures.mjs';

const defaults = { enabled: false, provider: 'duckduckgo', max_results: 5, timeout_seconds: 30, proxy_url: '', brave_key_set: false, tavily_key_set: false, deepseek_key_set: false, keenable_key_set: false };

test.describe('global web search settings', () => {
    test.use({ appPermissions: [...UI_PERMISSIONS, 'config:write'] });
    test('save, probe unsaved form, retain and clear credentials, and disable', async ({ page, mockApi }) => {
        let state = { ...defaults };
        mockApi.respond('GET', '/api/config/web-search', () => ({ json: state }));
        mockApi.respond('PUT', '/api/config/web-search', ({ body }) => {
            state = { ...state, enabled: body.enabled, provider: body.provider, max_results: body.max_results, timeout_seconds: body.timeout_seconds, proxy_url: body.proxy_url ? '********' : '' };
            for (const key of ['brave', 'tavily', 'deepseek', 'keenable']) {
                if (body[`${key}_api_key`]) state[`${key}_key_set`] = true;
                if (body.clear_keys.includes(key)) state[`${key}_key_set`] = false;
            }
            return { json: state };
        });
        mockApi.respond('POST', '/api/config/web-search/test', { json: { success: true, latency_ms: 25, response: { results: [{ title: 'Official source', url: 'https://example.com/docs', snippet: 'Reference summary' }] } } });
        const main = await visit(page, 'settings?section=web-search');
        await expect(page.getByRole('tab', { name: '联网搜索', exact: true })).toHaveAttribute('aria-selected', 'true');
        await main.getByLabel('搜索来源', { exact: true }).click();
        await page.getByText('DeepSeek · 需要 Key', { exact: true }).click();
        await main.getByLabel('DeepSeek Search API Key', { exact: true }).fill('fixture-search-key');
        await main.getByLabel('独立出口代理（可选）', { exact: true }).fill('socks5://localhost:1080');
        await main.getByRole('button', { name: '测试搜索', exact: true }).click();
        await expect(main.getByRole('link', { name: 'Official source' })).toBeVisible();
        expect(mockApi.calls('PUT', '/api/config/web-search')).toHaveLength(0);
        expect(mockApi.calls('POST', '/api/config/web-search/test').at(-1).body).toMatchObject({ provider: 'deepseek', enabled: false, deepseek_api_key: 'fixture-search-key' });
        await main.getByRole('switch', { name: '启用全局联网搜索' }).click();
        await main.getByRole('button', { name: '保存搜索配置' }).click();
        await expect(main.getByLabel('DeepSeek Search API Key', { exact: true })).toHaveValue('');
        await expect(main.getByText('密钥已配置', { exact: true })).toBeVisible();
        await expect(main.getByRole('button', { name: '保存搜索配置' })).toBeDisabled();
        await main.getByLabel('请求超时（5–120 秒）', { exact: true }).fill('45');
        await main.getByRole('button', { name: '保存搜索配置' }).click();
        await expect(main.getByRole('button', { name: '保存搜索配置' })).toBeDisabled();
        const save = mockApi.calls('PUT', '/api/config/web-search').at(-1).body;
        expect(save.deepseek_api_key).toBeUndefined();
        expect(save.proxy_url).toBe('********');
        await main.getByRole('switch', { name: '启用全局联网搜索' }).click();
        await main.getByRole('button', { name: '清除该密钥' }).click();
        await main.getByRole('button', { name: '保存搜索配置' }).click();
        await expect(main.getByText('尚未配置密钥', { exact: true })).toBeVisible();
        expect(mockApi.calls('PUT', '/api/config/web-search').at(-1).body).toMatchObject({ enabled: false, clear_keys: ['deepseek'] });
    });

    test('Keenable is opt-in, works without a key, and DuckDuckGo stays default', async ({ page, mockApi }) => {
        mockApi.respond('GET', '/api/config/web-search', { json: defaults });
        mockApi.respond('POST', '/api/config/web-search/test', { json: { success: true, latency_ms: 20, response: { results: [] } } });
        const main = await visit(page, 'settings?section=web-search');
        await expect(main.getByText('DuckDuckGo · 无需 Key', { exact: true })).toBeVisible();
        await main.getByLabel('搜索来源', { exact: true }).click();
        await page.getByText('Keenable · Key 可选', { exact: true }).click();
        await expect(main.getByText('未配置密钥，使用免 Key 公共端点', { exact: true })).toBeVisible();
        await main.getByRole('button', { name: '测试搜索', exact: true }).click();
        await expect(main.getByText('搜索请求成功', { exact: false })).toBeVisible();
        expect(mockApi.calls('POST', '/api/config/web-search/test').at(-1).body).toMatchObject({ provider: 'keenable' });
        expect(mockApi.calls('POST', '/api/config/web-search/test').at(-1).body.keenable_api_key).toBeUndefined();
    });

    test('mobile dark layout, test failure and invalid limits', async ({ page, mockApi }) => {
        await page.setViewportSize({ width: 390, height: 844 });
        await page.addInitScript(() => localStorage.setItem('cyberstrike-theme', 'dark'));
        mockApi.respond('GET', '/api/config/web-search', { json: defaults });
        mockApi.respond('POST', '/api/config/web-search/test', { json: { success: false, error: '搜索返回 HTTP 429' } });
        const main = await visit(page, 'settings?section=web-search');
        await main.getByRole('button', { name: '测试搜索', exact: true }).click();
        await expect(main.getByText('搜索返回 HTTP 429')).toBeVisible();
        await main.getByLabel('默认结果数量（1–10）', { exact: true }).fill('99');
        await main.getByRole('button', { name: '保存搜索配置' }).click();
        await expect(main.getByText('结果数量须为 1–10 的整数，超时须为 5–120 秒的整数。')).toBeVisible();
        expect(mockApi.calls('PUT', '/api/config/web-search')).toHaveLength(0);
        expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    });
});

test('read-only users cannot save or probe web search', async ({ page, mockApi }) => {
    mockApi.respond('GET', '/api/config/web-search', { json: defaults });
    const main = await visit(page, 'settings?section=web-search');
    await expect(main.getByRole('switch', { name: '启用全局联网搜索' })).toBeDisabled();
    await expect(main.getByRole('button', { name: '测试搜索', exact: true })).toBeDisabled();
    await expect(main.getByRole('button', { name: '保存搜索配置' })).toBeDisabled();
});
