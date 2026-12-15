import { expect, test, UI_PERMISSIONS, visit } from './fixtures.mjs';

const statusPath = '/api/system/update';
const checkPath = statusPath + '/check';
const applyPath = statusPath + '/apply';
const rollbackPath = statusPath + '/rollback/job';
const jobPath = statusPath + '/job';
const currentCommit = 'ab123456';
const nextCommit = 'cd123456';
const local = { installed: true, canBuild: true, commit: currentCommit };
const available = { ...local, remoteCommit: nextCommit, updateAvailable: true, behind: 1 };
const running = { id: 'fixture-update', kind: 'apply', state: 'running' };
const previousCommit = 'f3'.repeat(20);
const rollbackStatus = { ...local, hasRollback: true, rollbackTo: previousCommit };

test.use({ appPermissions: [...UI_PERMISSIONS, 'update:apply'] });

async function openUpdate(page) {
    const main = await visit(page, 'settings?section=update');
    await expect(main.getByRole('button', { name: '检查更新', exact: true })).toHaveCount(0);
    return main;
}

test('Update checks the configured source and reports when the versions match', async ({ page, mockApi }) => {
    mockApi.respond('GET', statusPath, { json: { status: local } });
    mockApi.respond('POST', checkPath, { json: { status: { ...local, remoteCommit: currentCommit } } });
    const main = await openUpdate(page);
    expect(mockApi.writes()).toEqual([]);
    await main.getByRole('button', { name: '更新', exact: true }).click();
    await expect(main.getByText('已是最新版', { exact: true })).toBeVisible();
    expect(mockApi.writes().map(entry => entry.path)).toEqual([checkPath]);
});

test('Update starts a single job and refreshes local status after it builds', async ({ page, mockApi }) => {
    let completed = false;
    const succeeded = { ...running, state: 'succeeded', result: {
        fromCommit: currentCommit, toCommit: nextCommit, binaryBuilt: true, needsRestart: true
    } };
    mockApi.respond('GET', statusPath, () => ({ json: {
        status: completed ? { ...local, commit: nextCommit } : local,
        job: completed ? succeeded : null,
        canRestart: false,
        needsRestart: completed
    } }));
    mockApi.respond('POST', checkPath, { json: { status: available } });
    mockApi.respond('POST', applyPath, { status: 202, json: { job_id: running.id, state: running.state } });
    mockApi.respond('GET', jobPath, () => ({ json: { job: completed ? succeeded : running } }));
    const main = await openUpdate(page);
    const update = main.getByRole('button', { name: '更新', exact: true });
    await update.click();
    await expect(main.getByText('进行中', { exact: true })).toBeVisible();
    await expect(update).toBeDisabled();
    expect(mockApi.writes().map(({ path, body }) => [path, body])).toEqual([
        [checkPath, {}],
        [applyPath, { restart: false }]
    ]);
    completed = true;
    await expect(main.getByText('已完成', { exact: true })).toBeVisible();
    await expect(main.getByText('二进制已换新，重启后才会生效', { exact: true })).toBeVisible();
    await expect(update).toBeEnabled();
});

test('Update reloads the page after the new service boot answers', async ({ page, mockApi }) => {
    let restarted = false;
    mockApi.respond('GET', statusPath, () => ({ json: {
        status: { ...local, commit: restarted ? nextCommit : currentCommit },
        buildRevision: restarted ? nextCommit + 'deadbeef' : currentCommit,
        bootID: restarted ? 'boot-new' : 'boot-old',
        autoRestart: true
    } }));
    mockApi.respond('POST', checkPath, { json: { status: available } });
    mockApi.respond('POST', applyPath, { status: 202, json: {
        job_id: running.id, state: running.state, bootID: 'boot-old'
    } });
    mockApi.respond('GET', jobPath, () => ({ json: { job: restarted ? null : running } }));
    const main = await openUpdate(page);
    await main.getByRole('button', { name: '更新', exact: true }).click();
    await expect(main.getByText('进行中', { exact: true })).toBeVisible();
    expect(mockApi.calls('POST', applyPath)[0].body).toEqual({ restart: true });
    restarted = true;
    await expect(main.getByText('还没有更新记录', { exact: true })).toBeVisible();
    await expect(main.getByText(nextCommit + 'dead', { exact: true })).toBeVisible();
    expect(mockApi.calls('POST', applyPath)).toHaveLength(1);
});

test('Update reports fetch failures and blocked installs without submitting a job', async ({ page, mockApi }) => {
    mockApi.respond('GET', statusPath, { json: { status: local } });
    const main = await openUpdate(page);
    const update = main.getByRole('button', { name: '更新', exact: true });

    mockApi.respond('POST', checkPath, { json: { status: { ...local, checkError: '示例更新源暂不可达' } } });
    await update.click();
    await expect(main.getByText('检查失败：示例更新源暂不可达', { exact: true })).toBeVisible();

    mockApi.respond('POST', checkPath, { json: { status: { ...available, ahead: 1, diverged: true } } });
    await update.click();
    await expect(main.getByText(/这是合并而不是下载/)).toBeVisible();

    mockApi.respond('POST', checkPath, { json: { status: {
        ...available, blockingChanges: [{ path: 'fixture.go', status: 'M' }]
    } } });
    await update.click();
    await expect(main.getByText(/有 1 个产品源码文件被本地改过/)).toBeVisible();
    expect(mockApi.writes().map(entry => entry.path)).toEqual([checkPath, checkPath, checkPath]);
});

test('Update handles a pending build at the same version and follows a concurrent job', async ({ page, mockApi }) => {
    const pending = { ...local, buildPending: true, remoteCommit: currentCommit };
    mockApi.respond('GET', statusPath, { json: { status: pending } });
    mockApi.respond('POST', checkPath, { json: { status: pending } });
    mockApi.respond('POST', applyPath, { status: 409, json: { error: '更新正在进行', job: running } });
    mockApi.respond('GET', jobPath, { json: { job: running } });
    const main = await openUpdate(page);
    const update = main.getByRole('button', { name: '更新', exact: true });
    await update.click();
    await expect(main.getByText('进行中', { exact: true })).toBeVisible();
    await expect(update).toBeDisabled();
    expect(mockApi.writes().map(entry => entry.path)).toEqual([checkPath, applyPath]);
});

test('Returning from Beta commits to Stable release tag requires confirmation before applying allowDowngrade', async ({ page, mockApi }) => {
    const downgradeStatus = {
        ...local,
        channel: 'stable',
        targetTag: 'v1.8.5',
        remoteCommit: nextCommit,
        updateAvailable: true,
        channelDowngrade: true,
        ahead: 4
    };
    mockApi.respond('GET', statusPath, { json: { status: local, canRestart: false } });
    mockApi.respond('POST', checkPath, { json: { status: downgradeStatus } });
    mockApi.respond('POST', applyPath, { status: 202, json: { job_id: running.id, state: running.state } });
    mockApi.respond('GET', jobPath, { json: { job: running } });

    const main = await openUpdate(page);
    await main.getByRole('button', { name: '更新', exact: true }).click();

    const dialog = page.getByRole('dialog');
    await expect(dialog.getByText('回退至正式版 v1.8.5', { exact: true })).toBeVisible();
    expect(mockApi.calls('POST', applyPath)).toHaveLength(0);

    await dialog.getByRole('button', { name: '取消', exact: true }).click();
    await expect(main.getByText('可回退至正式版 v1.8.5（回退 4 个提交）', { exact: true })).toBeVisible();
    expect(mockApi.calls('POST', applyPath)).toHaveLength(0);

    await main.getByRole('button', { name: '更新', exact: true }).click();
    await page.getByRole('dialog').getByRole('button', { name: '确认回退并更新', exact: true }).click();
    await expect(main.getByText('进行中', { exact: true })).toBeVisible();
    expect(mockApi.calls('POST', applyPath)[0].body).toEqual({ restart: false, allowDowngrade: true });
});

test('Rollback confirms the recorded version, then follows the job without fetching updates', async ({ page, mockApi }) => {
    const rollbackJob = { id: 'fixture-rollback', kind: 'rollback', state: 'running' };
    let completed = false;
    const result = { fromCommit: currentCommit, toCommit: previousCommit.slice(0, 8), needsRestart: true };
    const latestJob = () => completed ? { ...rollbackJob, state: 'succeeded', result } : rollbackJob;
    mockApi.respond('GET', statusPath, () => ({ json: {
        status: completed ? { ...local, commit: result.toCommit } : { ...rollbackStatus, rollbackVersion: 'v1.8.2' },
        job: completed ? latestJob() : null, needsRestart: completed
    } }));
    mockApi.respond('POST', rollbackPath, { status: 202, json: { job_id: rollbackJob.id, state: 'running' } });
    mockApi.respond('GET', jobPath, () => ({ json: { job: latestJob() } }));
    const main = await openUpdate(page);
    const rollback = main.getByRole('button', { name: '回滚到上一版本' });
    await rollback.click();
    const dialog = page.getByRole('dialog');
    await expect(dialog).toContainText('v1.8.2 · ' + previousCommit.slice(0, 12));
    await dialog.getByRole('button', { name: '取消' }).click();
    expect(mockApi.writes()).toEqual([]);
    await rollback.click();
    await dialog.getByRole('button', { name: '确认' }).click();
    await expect(main.getByText('进行中', { exact: true })).toBeVisible();
    await expect(rollback).toBeDisabled();
    await expect(main.getByRole('button', { name: '更新', exact: true })).toBeDisabled();
    completed = true;
    await expect(main.getByText('二进制已换新，重启后才会生效', { exact: true })).toBeVisible();
    await expect(main.getByText('无可回滚点', { exact: true })).toBeVisible();
    await expect(rollback).toBeDisabled();
    expect(mockApi.writes().map(({ path, body }) => [path, body])).toEqual([
        [rollbackPath, { targetCommit: previousCommit, restart: false }]
    ]);
});

test('Interrupted rollback can resume and reloads when the previous build answers', async ({ page, mockApi }) => {
    let restarted = false;
    mockApi.respond('GET', statusPath, () => ({ json: {
        status: restarted ? { ...local, commit: previousCommit.slice(0, 8) } : { ...rollbackStatus, rollbackPending: true },
        buildRevision: restarted ? previousCommit : currentCommit,
        bootID: restarted ? 'restored-boot' : 'initial-boot', autoRestart: true
    } }));
    mockApi.respond('POST', rollbackPath, { status: 202, json: { job_id: 'resume', state: 'running', bootID: 'initial-boot' } });
    mockApi.respond('GET', jobPath, () => ({ json: { job: restarted ? null : { id: 'resume', kind: 'rollback', state: 'running' } } }));
    const main = await openUpdate(page);
    await expect(main.getByText(/上一次回滚尚未完成/)).toBeVisible();
    await expect(main.getByRole('button', { name: '更新', exact: true })).toBeDisabled();
    await main.getByRole('button', { name: '回滚到上一版本' }).click();
    await page.getByRole('dialog').getByRole('button', { name: '确认' }).click();
    await expect(main.getByText('进行中', { exact: true })).toBeVisible();
    restarted = true;
    await expect(main.getByText('还没有更新记录', { exact: true })).toBeVisible();
    await expect(main.getByText(previousCommit.slice(0, 12), { exact: true })).toBeVisible();
    expect(mockApi.calls('POST', rollbackPath).map(call => call.body)).toEqual([{ targetCommit: previousCommit, restart: true }]);
});

test('Rollback reloads restored web assets when the previous binary is already running', async ({ page, mockApi }) => {
    let restored = false;
    const job = { id: 'restore', kind: 'rollback', state: 'succeeded', result: { toCommit: previousCommit.slice(0, 8), needsRestart: false } };
    mockApi.respond('GET', statusPath, () => ({ json: {
        status: restored ? { ...local, commit: previousCommit.slice(0, 8) } : rollbackStatus,
        job: restored ? job : null
    } }));
    mockApi.respond('POST', rollbackPath, () => {
        restored = true;
        return { status: 202, json: { job_id: job.id, state: 'running' } };
    });
    mockApi.respond('GET', jobPath, { json: { job } });
    const main = await openUpdate(page);
    await main.getByRole('button', { name: '回滚到上一版本' }).click();
    await Promise.all([
        page.waitForEvent('framenavigated', frame => frame === page.mainFrame()),
        page.getByRole('dialog').getByRole('button', { name: '确认' }).click()
    ]);
    await expect(main.getByText('无可回滚点', { exact: true })).toBeVisible();
    expect(mockApi.writes().map(call => call.path)).toEqual([rollbackPath]);
});

test('An unavailable rollback point or container deployment disables rollback', async ({ page, mockApi }) => {
    mockApi.respond('GET', statusPath, { json: { status: local } });
    const main = await openUpdate(page);
    const rollback = main.getByRole('button', { name: '回滚到上一版本' });
    await expect(rollback).toBeDisabled();
    mockApi.respond('GET', statusPath, { json: { status: rollbackStatus, containerMode: true } });
    await main.getByRole('button', { name: '刷新', exact: true }).click();
    await expect(main.getByText(/当前实例运行在 Docker 容器模式/)).toBeVisible();
    await expect(rollback).toBeDisabled();
    expect(mockApi.writes()).toEqual([]);
});

test('A newer settings page cannot submit an unconditional rollback to an older service', async ({ page, mockApi }) => {
    mockApi.respond('GET', statusPath, { json: { status: rollbackStatus } });
    mockApi.respond('POST', rollbackPath, { status: 404, json: { error: 'Unknown route' } });
    const main = await openUpdate(page);
    await main.getByRole('button', { name: '回滚到上一版本' }).click();
    await page.getByRole('dialog').getByRole('button', { name: '确认' }).click();
    await expect(main.getByText(/请先启用更新后的服务/)).toBeVisible();
    expect(mockApi.writes().map(call => call.path)).toEqual([rollbackPath]);
});

test.describe('Read-only update access', () => {
    test.use({ appPermissions: UI_PERMISSIONS });
    test('shows the previous version without allowing rollback', async ({ page, mockApi }) => {
        mockApi.respond('GET', statusPath, { json: { status: rollbackStatus } });
        const main = await openUpdate(page);
        await expect(main.getByText(previousCommit.slice(0, 12), { exact: true })).toBeVisible();
        await expect(main.getByRole('button', { name: '回滚到上一版本' })).toBeDisabled();
        expect(mockApi.writes()).toEqual([]);
    });
});
