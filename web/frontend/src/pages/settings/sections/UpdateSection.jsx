/**
 * 更新源配置、远端版本检查和更新进度。
 */
import { useEffect, useState } from 'react';
import { Banner, Button, Input, Select, Space, Tag, Timeline, Typography } from '@douyinfe/semi-ui';
import { IconDownload, IconRefresh } from '@douyinfe/semi-icons';
import { api, errorMessage } from '../../../lib/http';
import { useAuth } from '../../../lib/auth';
import { useT } from '../../../lib/i18n';
import { useResource } from '../../../components/hooks';
import { confirmAction, ErrorBanner, KeyValueList, SectionCard, toastSuccess, toastWarning } from '../../../components/ui';
import { formatDateTime, formatNumber, truncate } from '../../../lib/format';
import { Hint, LoadingBlock, Mono, PermissionBanner } from './common';

const { Text } = Typography;

function shortCommit(commit) {
    const value = String(commit || '');
    return value ? value.slice(0, 12) : '—';
}

function yesNo(t, value) {
    return value
        ? <Tag size="small" color="green">{t('common.yes', null, '是')}</Tag>
        : <Tag size="small" color="grey">{t('common.no', null, '否')}</Tag>;
}

function jobStateLabel(t, state) {
    if (state === 'running') return t('update.stateRunning', null, '进行中');
    if (state === 'succeeded') return t('update.stateSucceeded', null, '已完成');
    if (state === 'failed') return t('update.stateFailed', null, '失败');
    return t('update.stateUnknown', null, '未知状态');
}

function jobStateColor(state) {
    if (state === 'succeeded') return 'green';
    if (state === 'failed') return 'red';
    if (state === 'running') return 'blue';
    return 'grey';
}

function updateBlocker(t, status) {
    if (status.rollbackPending) return t('updateUi.rollbackPending');
    if (!status.installed) return t('update.blockedNotGitTree');
    if (status.diverged) return t('update.blockedDiverged', { ahead: status.ahead, behind: status.behind });
    if (!status.updateAvailable && !status.buildPending) return '';
    if (status.blockingChanges?.length) return t('update.blockedLocalEdits', { n: status.blockingChanges.length });
    return '';
}

export default function UpdateSection() {
    const t = useT();
    const { hasPermission } = useAuth();
    const canRead = hasPermission('update:read');
    const canManage = hasPermission('update:apply');

    const consoleRes = useResource(() => api.get('/system/update'), [canRead], { skip: !canRead });
    const [job, setJob] = useState(null);
    const [action, setAction] = useState('');
    const [checkResult, setCheckResult] = useState(null);
    const [actionError, setActionError] = useState(null);
    const [rollbackError, setRollbackError] = useState(null);
    const [activation, setActivation] = useState(null);
    const [sourceDraft, setSourceDraft] = useState(null);
    const [channelDraft, setChannelDraft] = useState(null);
    const [branchDraft, setBranchDraft] = useState(null);
    const [proxyDraft, setProxyDraft] = useState(null);
    const [branchSearch, setBranchSearch] = useState('');
    const [remoteBranches, setRemoteBranches] = useState([]);
    const [remoteDefaultBranch, setRemoteDefaultBranch] = useState('');
    const [loadingBranches, setLoadingBranches] = useState(false);
    const [savingSource, setSavingSource] = useState(false);
    const [sourceError, setSourceError] = useState(null);

    useEffect(() => {
        if (consoleRes.data) setJob(consoleRes.data.job || null);
    }, [consoleRes.data]);

    const running = job?.state === 'running';
    const restarting = job?.state === 'succeeded' && job.restartRequested;
    const watchedJob = running || restarting ? job.id : null;
    const jobActivation = activation?.id === job?.id ? activation : null;
    const previousBootID = jobActivation?.bootID || consoleRes.data?.bootID;
    const targetCommit = jobActivation?.target || job?.result?.toCommit;
    const reloadStatus = consoleRes.reload;
    const needsRestart = consoleRes.data?.needsRestart;
    const containerMode = Boolean(consoleRes.data?.containerMode);
    const source = consoleRes.data?.source;
    const sourceRepo = source?.repo || '';
    const sourceChannel = source?.channel || 'stable';
    const sourceBranch = source?.branch || '';
    const sourceProxy = source?.proxy || '';
    const sourceValue = sourceDraft ?? sourceRepo;
    const channelValue = channelDraft ?? sourceChannel;
    const branchValue = branchDraft ?? sourceBranch;
    const proxyValue = proxyDraft ?? sourceProxy;
    const isBetaChannel = channelValue === 'beta';
    const sourceChanged = sourceValue.trim() !== sourceRepo
        || channelValue !== sourceChannel
        || branchValue.trim() !== sourceBranch
        || proxyValue.trim() !== sourceProxy;
    const busy = Boolean(action || running || restarting);
    const sourceBusy = savingSource || busy || consoleRes.loading;
    const localStatus = consoleRes.data?.status;
    const rollbackTarget = localStatus?.hasRollback && localStatus.rollbackTo;
    const rollbackLabel = [localStatus?.rollbackVersion, shortCommit(rollbackTarget)].filter(Boolean).join(' · ');
    const canRollback = canManage && !containerMode && !sourceBusy && Boolean(rollbackTarget);
    const autoRestart = Boolean(consoleRes.data?.autoRestart ?? consoleRes.data?.canRestart);

    useEffect(() => {
        if (!watchedJob) return;
        let cancelled = false;
        let timer;
        const poll = async () => {
            try {
                const { job: latest } = await api.get('/system/update/job', undefined, { timeout: 5000 });
                if (cancelled) return;
                if (latest?.id === watchedJob) {
                    setJob(latest);
                    if (latest.state !== 'running' && !latest.restartRequested) {
                        setCheckResult(null);
                        if (latest.state === 'succeeded') {
                            if (latest.result?.needsRestart) toastWarning(t('update.needsRestartToast'));
                            else if (latest.kind === 'rollback') {
                                // The previous binary is already live. Pick up its restored web assets too.
                                window.location.reload();
                                return;
                            }
                            else toastSuccess(t('update.jobDoneToast'));
                        }
                        reloadStatus({ silent: true });
                        return;
                    }
                } else {
                    // The new process starts with an empty job list. Confirm the
                    // new boot before reloading the frontend bundle.
                    const status = await api.get('/system/update', undefined, { timeout: 5000 });
                    if (cancelled) return;
                    const newBoot = previousBootID && status.bootID && status.bootID !== previousBootID;
                    const revision = status.buildRevision || status.status?.commit;
                    const matchesBuild = !targetCommit || (revision && (revision.startsWith(targetCommit) || targetCommit.startsWith(revision)));
                    if (newBoot && matchesBuild && !status.needsRestart) {
                        window.location.reload();
                        return;
                    }
                    if (!newBoot && status.job?.id && status.job.id !== watchedJob) {
                        setCheckResult(null);
                        reloadStatus({ silent: true });
                        return;
                    }
                }
            } catch {
                // Temporary connection failures during a restart are expected.
            }
            if (!cancelled) timer = setTimeout(poll, 2000);
        };
        poll();
        return () => {
            cancelled = true;
            clearTimeout(timer);
        };
    }, [watchedJob, previousBootID, targetCommit, reloadStatus, t]);

    const startJob = async (kind, target, allowDowngrade = false) => {
        const body = kind === 'rollback'
            ? { targetCommit: target, restart: autoRestart }
            : allowDowngrade
                ? { restart: autoRestart, allowDowngrade: true }
                : { restart: autoRestart };
        try {
            const path = kind === 'rollback' ? '/system/update/rollback/job' : '/system/update/apply';
            const response = await api.post(path, body);
            if (!response?.job_id) throw new Error(t('updateUi.jobMissing'));
            setActivation({ id: response.job_id, bootID: response.bootID, target });
            setJob({ id: response.job_id, kind, state: response.state || 'running', restartRequested: autoRestart });
        } catch (error) {
            if (error.status !== 409 || !error.payload?.job?.id) throw error;
            setActivation({ id: error.payload.job.id, bootID: error.payload.bootID });
            setJob(error.payload.job);
        }
    };

    const update = async () => {
        if (!canManage || containerMode || sourceBusy || sourceChanged || localStatus?.rollbackPending) return;
        setAction('checking');
        setActionError(null);
        setRollbackError(null);
        setCheckResult(null);
        let applyRequested = false;
        try {
            const { status } = await api.post('/system/update/check', {});
            if (!status) throw new Error(t('updateUi.statusMissing'));
            setCheckResult(status);
            consoleRes.setData(previous => ({ ...previous, status }));
            if (status.checkError) return;

            const blocker = updateBlocker(t, status);
            if (blocker) {
                setActionError(new Error(blocker));
                return;
            }
            if (!status.updateAvailable && !status.buildPending) {
                if (needsRestart) toastWarning(t('update.needsRestartToast'));
                else if (status.ahead > 0) toastSuccess(t('updateUi.noNewerVersion'));
                else toastSuccess(t('updateUi.currentVersion'));
                return;
            }

            if (status.channelDowngrade) {
                const tagLabel = status.targetTag || '—';
                confirmAction({
                    title: t('updateUi.confirmDowngradeTitle', { tag: tagLabel }, `回退至正式版 ${tagLabel}`),
                    content: t(
                        'updateUi.confirmDowngradeDesc',
                        { tag: tagLabel, n: status.ahead || 0 },
                        `当前代码包含领先正式版 ${tagLabel} 的 ${status.ahead || 0} 个开发提交。确认后将切换到正式版标签 ${tagLabel} 并重新编译（配置文件、数据、角色与技能等本地内容会自动保留）。`
                    ),
                    okText: t('updateUi.confirmDowngradeBtn', null, '确认回退并更新'),
                    cancelText: t('common.cancel', null, '取消'),
                    onOk: async () => {
                        setAction('starting');
                        try {
                            await startJob('apply', undefined, true);
                        } catch (error) {
                            setActionError(new Error(t('update.applyFailed', { reason: errorMessage(error) })));
                            reloadStatus({ silent: true });
                        } finally {
                            setAction('');
                        }
                    }
                });
                return;
            }

            applyRequested = true;
            setAction('starting');
            await startJob('apply');
        } catch (error) {
            setActionError(new Error(t(applyRequested ? 'update.applyFailed' : 'update.checkFailed', { reason: errorMessage(error) })));
            if (applyRequested) reloadStatus({ silent: true });
        } finally {
            setAction('');
        }
    };

    const confirmRollback = () => {
        if (!canRollback) return;
        confirmAction({
            title: t('update.rollbackBtn'),
            content: <>{t('update.confirmRollback', { commit: rollbackLabel })} {t(autoRestart ? 'update.rollbackAutoRestart' : 'update.restartNotWired')}</>,
            okText: t('common.confirm'),
            cancelText: t('common.cancel'),
            onOk: async () => {
                setAction('rollback');
                setRollbackError(null);
                setActionError(null);
                setCheckResult(null);
                try {
                    await startJob('rollback', rollbackTarget);
                } catch (error) {
                    const reason = error.status === 404 ? t('update.rollbackNeedsNewService') : errorMessage(error);
                    setRollbackError(new Error(t('update.rollbackFailed', { reason })));
                    await reloadStatus({ silent: true });
                } finally {
                    setAction('');
                }
            }
        });
    };

    const fetchBranches = async () => {
        setLoadingBranches(true);
        setSourceError(null);
        try {
            const repoTrimmed = sourceValue.trim();
            const proxyTrimmed = proxyValue.trim();
            const query = {};
            if (repoTrimmed !== sourceRepo || repoTrimmed) query.repo = repoTrimmed;
            if (proxyTrimmed !== sourceProxy || proxyTrimmed) query.proxy = proxyTrimmed;
            const payload = await api.get('/system/update/branches', Object.keys(query).length > 0 ? query : undefined);
            const list = Array.isArray(payload?.branches) ? payload.branches : [];
            setRemoteBranches(list);
            setRemoteDefaultBranch(payload?.defaultBranch || '');
            toastSuccess(t('updateUi.branchesLoaded', { n: list.length }, `已获取 ${list.length} 个远端分支`));
        } catch (error) {
            setSourceError(error);
        } finally {
            setLoadingBranches(false);
        }
    };

    const saveSource = async event => {
        event.preventDefault();
        if (!source || !canManage || !sourceChanged || sourceBusy) return;
        setSavingSource(true);
        setSourceError(null);
        try {
            const payload = await api.post('/system/update/source', {
                repo: sourceValue.trim(),
                channel: channelValue,
                branch: branchValue.trim(),
                proxy: proxyValue.trim()
            });
            if (!payload?.source || typeof payload.source.repo !== 'string') {
                throw new Error(t('updateUi.sourceResponseMissing', null, '服务端未返回更新源，刷新后可核对配置。'));
            }
            consoleRes.setData(previous => ({ ...previous, source: payload.source }));
            setSourceDraft(null);
            setChannelDraft(null);
            setBranchDraft(null);
            setProxyDraft(null);
            setCheckResult(null);
            setActionError(null);
            toastSuccess(t('update.sourceSaveOk', null, '更新源已保存'));
        } catch (error) {
            setSourceError(error);
        } finally {
            setSavingSource(false);
        }
    };

    if (!canRead) {
        return <PermissionBanner permission="update:read" label={t('settings.nav.update', null, '读取安装树版本')} />;
    }
    if (consoleRes.loading && !consoleRes.data) return <LoadingBlock rows={6} />;

    const snapshot = checkResult || consoleRes.data?.status || {};
    const binaryBuiltAt = consoleRes.data?.binaryBuiltAt;

    const activeChannel = source?.channel || snapshot.channel || 'stable';

    const facts = [
        { label: t('update.root', null, '安装目录'), value: <Mono>{snapshot.root || '—'}</Mono> },
        { label: t('update.gitTree', null, 'Git 安装树'), value: yesNo(t, snapshot.installed) },
        {
            label: t('updateUi.channel', null, '更新通道'),
            value: activeChannel === 'beta'
                ? <Tag size="small" color="amber">{t('updateUi.channelBetaTag', null, 'Beta 版（开发提交）')}</Tag>
                : <Tag size="small" color="green">{t('updateUi.channelStableTag', null, '正式版（稳定标签）')}</Tag>
        },
        { label: t('update.branch', null, '当前分支'), value: snapshot.branch || '—' },
        activeChannel === 'beta'
            ? {
                label: t('updateUi.targetBranch', null, '目标分支'),
                value: sourceBranch
                    ? <Space spacing={4}><Mono>{sourceBranch}</Mono>{snapshot.branch && sourceBranch !== snapshot.branch && <Tag size="small" color="amber">{t('updateUi.branchSwitchPending', null, '待切换')}</Tag>}</Space>
                    : <Text type="tertiary">{t('updateUi.followDefaultBranch', null, '跟随仓库默认分支')}</Text>
            }
            : {
                label: t('updateUi.targetRelease', null, '目标正式版'),
                value: snapshot.targetTag
                    ? <Mono>{snapshot.targetTag}</Mono>
                    : <Text type="tertiary">{t('updateUi.followLatestStableTag', null, '跟随最新正式版标签（vX.Y.Z）')}</Text>
            },
        { label: t('updateUi.repo', null, '更新源仓库'), value: <Mono>{source?.repo || source?.defaultRepo || snapshot.repo || '—'}</Mono> },
        {
            label: t('updateUi.proxy', null, '更新代理'),
            value: (source?.proxy || snapshot.proxy)
                ? <Mono>{source?.proxy || snapshot.proxy}</Mono>
                : <Text type="tertiary">{t('updateUi.followSystemEnv', null, '跟随系统环境')}</Text>
        },
        { label: t('update.commit', null, '当前提交'), value: <Mono>{shortCommit(snapshot.commit)}</Mono> },
        !containerMode && { label: t('update.previousVersion'), value: rollbackTarget ? <Mono>{rollbackLabel}</Mono> : t('update.rollbackMissing') },
        { label: t('update.subject', null, '提交说明'), value: truncate(snapshot.subject || '—', 80) },
        { label: t('update.committedAt', null, '提交时间'), value: snapshot.committedAt ? formatDateTime(snapshot.committedAt) : '—' },
        { label: t('update.runningBuild', null, '运行构建'), value: consoleRes.data?.buildRevision ? shortCommit(consoleRes.data.buildRevision) : '—' },
        { label: t('update.toolchainFound', null, 'Go 工具链'), value: yesNo(t, snapshot.canBuild) },
        { label: t('update.binaryPresent', null, '已构建二进制'), value: yesNo(t, snapshot.hasBinary) },
        { label: t('updateUi.buildPending', null, '待编译'), value: yesNo(t, snapshot.buildPending) },
        {
            label: t('update.restartPending', null, '需重启激活'),
            value: needsRestart
                ? <Space spacing={4}><Tag size="small" color="amber">{t('common.yes', null, '是')}</Tag>
                    {binaryBuiltAt && <Text type="tertiary" size="small">{formatDateTime(binaryBuiltAt)}</Text>}</Space>
                : <Tag size="small" color="green">{t('common.no', null, '否')}</Tag>
        },
        { label: t('updateUi.localChanges', null, '本机改动文件数'), value: formatNumber((snapshot.localChanges || []).length) },
        { label: t('updateUi.blockingChanges', null, '阻止更新的文件数'), value: formatNumber((snapshot.blockingChanges || []).length) }
    ];

    const incoming = Array.isArray(checkResult?.incoming) ? checkResult.incoming : [];

    return (
        <>
            <ErrorBanner error={consoleRes.error} onRetry={consoleRes.reload} />
            <SectionCard
                title={t('update.installTitle', null, '安装信息')}
                description={t('updateUi.pageHint')}
                extra={(
                    <Space wrap>
                        <Button icon={<IconRefresh aria-hidden="true" />} onClick={() => { setCheckResult(null); reloadStatus(); }} loading={consoleRes.loading} disabled={savingSource || busy}>
                            {t('common.refresh', null, '刷新')}
                        </Button>
                        <Button disabled={!canRollback} loading={action === 'rollback'} onClick={confirmRollback}>
                            {t('update.rollbackBtn')}
                        </Button>
                        <Button
                            theme="solid"
                            type="primary"
                            icon={<IconDownload aria-hidden="true" />}
                            loading={action === 'checking' || action === 'starting'}
                            disabled={!canManage || containerMode || sourceBusy || sourceChanged || localStatus?.rollbackPending}
                            onClick={update}
                        >
                            {t(action === 'checking' ? 'update.checking' : action === 'starting' ? 'updateUi.starting' : 'updateUi.updateButton')}
                        </Button>
                    </Space>
                )}
            >
                <ErrorBanner error={rollbackError} />
                {localStatus?.rollbackPending && <Hint>{t('update.rollbackPendingHint')}</Hint>}
                {containerMode && (
                    <Banner
                        type="info"
                        bordered
                        closeIcon={null}
                        style={{ marginBottom: 12 }}
                        description={t(
                            'updateUi.containerModeHint',
                            null,
                            '当前实例运行在 Docker 容器模式，容器内源码拉取与重编译已禁用。请通过拉取新镜像或重新构建升级（如 docker compose pull && docker compose up -d），挂载的数据卷与配置会自动保留。'
                        )}
                    />
                )}
                {!canManage && (
                    <Hint>{t('updateUi.updatePermission')}</Hint>
                )}
                {sourceChanged && <Hint>{t('updateUi.saveSourceFirst')}</Hint>}
                <KeyValueList items={facts} columns={3} />
                {snapshot.goToolchain && (
                    <Hint>{t('updateUi.toolchainPath', null, 'Go 工具链路径')} <Mono>{snapshot.goToolchain}</Mono></Hint>
                )}
            </SectionCard>

            {source && (
                <SectionCard title={t('update.sourceTitle', null, '更新源')}>
                    <form className="settings-update-source-form" onSubmit={saveSource}>
                        <label className="settings-field">
                            <Text size="small" type="tertiary">{t('update.sourceUrlLabel', null, '更新源仓库地址')}</Text>
                            <Input
                                value={sourceValue}
                                onChange={value => {
                                    setSourceDraft(value);
                                    setRemoteBranches([]);
                                    setSourceError(null);
                                }}
                                placeholder={source.defaultRepo}
                                readOnly={!canManage}
                                disabled={savingSource}
                            />
                        </label>
                        <div className="settings-field" style={{ marginTop: 12 }}>
                            <Text size="small" type="tertiary">{t('updateUi.channelLabel', null, '更新通道')}</Text>
                            <div>
                                <Select
                                    value={channelValue}
                                    onChange={value => {
                                        setChannelDraft(value || 'stable');
                                        setSourceError(null);
                                    }}
                                    disabled={!canManage || savingSource}
                                    style={{ width: 420, maxWidth: '100%' }}
                                    aria-label={t('updateUi.channelLabel', null, '更新通道')}
                                    optionList={[
                                        {
                                            value: 'stable',
                                            label: t('updateUi.channelStableOption', null, '正式版 — 仅更新已打 vX.Y.Z 标签的稳定版本（默认）')
                                        },
                                        {
                                            value: 'beta',
                                            label: t('updateUi.channelBetaOption', null, 'Beta 版 — 随时跟随开发者最新分支提交')
                                        }
                                    ]}
                                />
                            </div>
                        </div>
                        {isBetaChannel && (
                            <div className="settings-field" style={{ marginTop: 12 }}>
                                <Text size="small" type="tertiary">{t('updateUi.targetBranchLabel', null, '目标分支（留空 = 跟随仓库默认分支）')}</Text>
                                <Space style={{ width: '100%' }} wrap>
                                    <Select
                                        value={branchValue || undefined}
                                        onChange={value => {
                                            setBranchDraft(value || '');
                                            setBranchSearch('');
                                            setSourceError(null);
                                        }}
                                        onSearch={value => setBranchSearch(String(value || ''))}
                                        onDropdownVisibleChange={visible => {
                                            if (visible && remoteBranches.length === 0 && !loadingBranches) {
                                                fetchBranches();
                                            }
                                        }}
                                        placeholder={t('updateUi.targetBranchPlaceholder', null, '留空跟随默认分支，或选择/输入分支名')}
                                        filter
                                        showClear
                                        loading={loadingBranches}
                                        disabled={!canManage || savingSource}
                                        style={{ width: 340, maxWidth: '100%' }}
                                        optionList={[
                                            ...new Set([
                                                ...(remoteBranches || []),
                                                ...(sourceBranch ? [sourceBranch] : []),
                                                ...(branchValue && branchValue.trim() ? [branchValue.trim()] : []),
                                                ...(branchSearch.trim() ? [branchSearch.trim()] : [])
                                            ])
                                        ].map(name => ({
                                            value: name,
                                            label: name === remoteDefaultBranch
                                                ? `${name} (${t('updateUi.defaultBranchTag', null, '默认')})`
                                                : name
                                        }))}
                                    />
                                    <Button
                                        icon={<IconRefresh aria-hidden="true" />}
                                        loading={loadingBranches}
                                        disabled={savingSource}
                                        onClick={fetchBranches}
                                    >
                                        {t('updateUi.fetchBranches', null, '获取远端分支')}
                                    </Button>
                                </Space>
                                <Hint>{t('updateUi.betaChannelHint', null, 'Beta 通道会直接拉取所选分支上的最新开发提交；若后续切回正式版，确认后可回退至最新稳定标签。')}</Hint>
                            </div>
                        )}
                        <label className="settings-field" style={{ marginTop: 12 }}>
                            <Text size="small" type="tertiary">{t('updateUi.proxyLabel', null, '更新代理（留空 = 跟随系统环境）')}</Text>
                            <Input
                                value={proxyValue}
                                onChange={value => {
                                    setProxyDraft(value);
                                    setRemoteBranches([]);
                                    setSourceError(null);
                                }}
                                placeholder={t('updateUi.proxyPlaceholder', null, '例如 http://192.168.1.2:7890 或 socks5://127.0.0.1:1080（虚拟机/WSL 请填宿主机局域网 IP）')}
                                showClear={canManage}
                                readOnly={!canManage}
                                disabled={savingSource}
                            />
                        </label>
                        {canManage ? (
                            <>
                                <Hint>{t('update.sourceRepoHint', null, '留空即使用官方仓库（支持 HTTPS、镜像加速地址或 git@host:owner/repo.git）；分支留空即跟随默认分支。')}</Hint>
                                <Hint>{t('updateUi.sourceSaveBranchHint', null, '保存会修改配置文件中的 update.repo、update.branch 与 update.proxy，下次点击「更新」时自动生效（Git 拉取与编译均走该代理）。')}</Hint>
                                <div>
                                    <Button htmlType="submit" theme="solid" loading={savingSource}
                                        disabled={!sourceChanged || sourceBusy}>
                                        {t('update.sourceSaveBtn', null, '保存更新源')}
                                    </Button>
                                </div>
                                {running && <Hint>{t('update.blockedJobRunning', null, '已有更新在进行中，请等它结束。')}</Hint>}
                            </>
                        ) : (
                            <Hint>{t('updateUi.sourcePermission', null, '需要更新管理权限才能在这里保存地址。')}</Hint>
                        )}
                        <ErrorBanner error={sourceError} />
                    </form>
                </SectionCard>
            )}

            <SectionCard title={t('update.remoteTitle', null, '远端版本')}>
                <ErrorBanner error={actionError} onRetry={canManage && !sourceBusy && !sourceChanged && !localStatus?.rollbackPending ? update : undefined} />
                {!checkResult && !actionError && (
                    <Text type="tertiary">{t('updateUi.versionUnchecked', null, '尚未检查远端版本。')}</Text>
                )}
                {checkResult && (
                    <>
                        {checkResult.checkError ? (
                            <Banner
                                type="warning"
                                bordered
                                closeIcon={null}
                                description={t('update.checkFailed', { reason: checkResult.checkError }, `检查失败：${checkResult.checkError}`)}
                            />
                        ) : (
                            <Space wrap spacing={8}>
                                {checkResult.installed && (
                                    <Tag size="small" color={checkResult.updateAvailable || checkResult.buildPending || needsRestart ? 'amber' : 'green'}>
                                        {checkResult.channelDowngrade
                                            ? t('updateUi.channelDowngradeTag', { tag: checkResult.targetTag || '—', n: checkResult.ahead || 0 }, `可回退至正式版 ${checkResult.targetTag || ''}（回退 ${checkResult.ahead || 0} 个提交）`)
                                            : checkResult.branchSwitch
                                            ? t('updateUi.branchSwitchTag', { from: checkResult.branch, to: checkResult.targetBranch }, `切换分支：${checkResult.branch} → ${checkResult.targetBranch}`)
                                            : checkResult.updateAvailable && checkResult.targetTag
                                            ? t('updateUi.stableBehindTag', { tag: checkResult.targetTag, n: checkResult.behind }, `发现新正式版 ${checkResult.targetTag}（落后 ${checkResult.behind} 个提交）`)
                                            : checkResult.updateAvailable ? t('update.behindCount', { n: checkResult.behind })
                                            : checkResult.buildPending ? t('updateUi.buildPending')
                                            : needsRestart ? t('update.restartNeeded')
                                            : t(checkResult.ahead > 0 ? 'updateUi.noNewerVersion' : 'updateUi.currentVersion')}
                                    </Tag>
                                )}
                                {checkResult.ahead > 0 && (
                                    <Tag size="small" color="blue">{t('update.aheadCount', { n: checkResult.ahead }, `领先 ${checkResult.ahead} 个提交`)}</Tag>
                                )}
                                {checkResult.diverged && <Tag size="small" color="red">{t('updateUi.diverged', null, '本机与远端提交历史已分叉')}</Tag>}
                                <Text type="tertiary">
                                    {t('update.remoteHead', null, '远端 HEAD')}：<Mono>{shortCommit(checkResult.remoteCommit)}</Mono>
                                    {(checkResult.targetTag || checkResult.targetBranch) ? `（${checkResult.targetTag || checkResult.targetBranch}）` : ''}
                                </Text>
                            </Space>
                        )}
                        {(checkResult.remoteSubject || incoming.length > 0) && (
                            <div className="settings-incoming">
                                <Text type="tertiary" size="small">{t('update.incomingTitle', null, '待合入提交')}</Text>
                                <ul>
                                    {incoming.slice(0, 10).map((item, index) => (
                                        <li key={`${item.commit || 'commit'}-${index}`}>
                                            <Mono>{shortCommit(item.commit)}</Mono> {truncate(item.subject || '', 90)}
                                        </li>
                                    ))}
                                </ul>
                                {checkResult.incomingTotal > Math.min(10, incoming.length) && (
                                    <Hint>{t('update.incomingTruncated', { total: checkResult.incomingTotal, shown: Math.min(10, incoming.length) })}</Hint>
                                )}
                            </div>
                        )}
                    </>
                )}
            </SectionCard>

            <SectionCard
                title={t('update.jobTitle', null, '更新任务进度')}
                extra={job ? <Tag size="small" color={jobStateColor(job.state)}>{jobStateLabel(t, job.state)}</Tag> : null}
            >
                {restarting && <Hint>{t('update.restartRequestedToast')}</Hint>}
                {needsRestart && !busy && <Hint>{t('update.needsRestartToast')}</Hint>}
                {snapshot.buildPending && !busy && <Hint>{t('updateUi.resumeBuild')}</Hint>}
                {!job && <Text type="tertiary">{t('update.noJob', null, '暂无更新任务记录。')}</Text>}
                {job && (
                    <>
                        <KeyValueList
                            columns={3}
                            items={[
                                { label: t('updateUi.taskId', null, '任务编号'), value: <Mono>{shortCommit(job.id)}</Mono> },
                                { label: t('updateUi.kind', null, '任务类型'), value: job.kind ? t('updateUi.kinds.' + job.kind, null, job.kind) : '—' },
                                { label: t('updateUi.started', null, '开始时间'), value: job.started ? formatDateTime(job.started) : '—' },
                                { label: t('updateUi.finished', null, '结束时间'), value: job.finished ? formatDateTime(job.finished) : '—' },
                                { label: t('updateUi.restartRequested', null, '已请求重启'), value: yesNo(t, job.restartRequested) },
                                { label: t('updateUi.restartError', null, '重启错误'), value: job.restartError || '—' }
                            ]}
                        />
                        {Array.isArray(job.steps) && job.steps.length > 0 && (
                            <Timeline className="settings-update-steps">
                                {job.steps.map((step, index) => (
                                    <Timeline.Item key={`${step.phase}-${index}`}>
                                        <Text strong>{t('updateUi.phases.' + step.phase, null, step.phase)}</Text>
                                        <div><Text type="tertiary" size="small">{truncate(step.message || '', 160)}</Text></div>
                                        <Text type="tertiary" size="small">{step.at ? formatDateTime(step.at) : ''}</Text>
                                    </Timeline.Item>
                                ))}
                            </Timeline>
                        )}
                        {job.result && (
                            <KeyValueList
                                columns={3}
                                items={[
                                    { label: t('updateUi.fromCommit', null, '更新前提交'), value: <Mono>{shortCommit(job.result.fromCommit)}</Mono> },
                                    { label: t('updateUi.toCommit', null, '更新后提交'), value: <Mono>{shortCommit(job.result.toCommit)}</Mono> },
                                    { label: t('update.resultCommits', null, '并入提交数'), value: formatNumber(job.result.commits) },
                                    { label: t('update.resultFiles', null, '改动文件数'), value: formatNumber(job.result.filesTouched) },
                                    { label: t('updateUi.keptContent', null, '保留的本机文件数'), value: formatNumber((job.result.keptContent || []).length) },
                                    { label: t('updateUi.overwritten', null, '覆盖的文件数'), value: formatNumber((job.result.overwritten || []).length) }
                                ]}
                            />
                        )}
                        {job.failure && (
                            <Banner
                                type="danger"
                                bordered
                                closeIcon={null}
                                description={(
                                    <div>
                                        <div>{job.failure.message || job.failure.reason}</div>
                                        {(job.failure.items || []).length > 0 && (
                                            <ul>
                                                {job.failure.items.slice(0, 6).map(item => <li key={item}>{item}</li>)}
                                            </ul>
                                        )}
                                    </div>
                                )}
                            />
                        )}
                    </>
                )}
            </SectionCard>
        </>
    );
}
