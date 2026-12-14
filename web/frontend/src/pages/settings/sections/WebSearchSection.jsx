import { useCallback, useEffect, useState } from 'react';
import { Banner, Button, Input, Select, Space, Switch, Tag, Typography } from '@douyinfe/semi-ui';
import { api } from '../../../lib/http';
import { useAuth } from '../../../lib/auth';
import { useT } from '../../../lib/i18n';
import { useResource } from '../../../components/hooks';
import { ErrorBanner, SectionCard, toastSuccess } from '../../../components/ui';
import { Hint, LoadingBlock, PermissionBanner } from './common';

const { Text } = Typography;
const providers = ['duckduckgo', 'brave', 'tavily', 'deepseek', 'keenable'];
const names = { duckduckgo: 'DuckDuckGo', brave: 'Brave', tavily: 'Tavily', deepseek: 'DeepSeek', keenable: 'Keenable' };
const initial = { enabled: false, provider: 'duckduckgo', max_results: 5, timeout_seconds: 30, proxy_url: '' };

export default function WebSearchSection() {
    const t = useT();
    const tr = (key) => t(`webSearch.${key}`);
    const { hasPermission } = useAuth();
    const canRead = hasPermission('config:read');
    const canWrite = hasPermission('config:write');
    const loader = useCallback(({ signal } = {}) => api.get('/config/web-search', {}, { signal }), []);
    const resource = useResource(loader, [], { skip: !canRead });
    const [form, setForm] = useState(initial);
    const [keys, setKeys] = useState({});
    const [clearKeys, setClearKeys] = useState([]);
    const [query, setQuery] = useState('CyberStrikeAI');
    const [busy, setBusy] = useState('');
    const [error, setError] = useState(null);
    const [probe, setProbe] = useState(null);
    useEffect(() => { if (resource.data) { setForm({ ...initial, ...resource.data }); setKeys({}); setClearKeys([]); } }, [resource.data]);
    const locked = !canWrite || Boolean(busy);
    const changed = JSON.stringify(form) !== JSON.stringify({ ...initial, ...resource.data }) || Object.values(keys).some(Boolean) || clearKeys.length > 0;
    const update = (key, value) => { setForm(previous => ({ ...previous, [key]: value })); setProbe(null); };
    const payload = () => {
        const max = Number(form.max_results), timeout = Number(form.timeout_seconds);
        if (!Number.isInteger(max) || max < 1 || max > 10 || !Number.isInteger(timeout) || timeout < 5 || timeout > 120) throw new Error(tr('rangeError'));
        return { enabled: form.enabled, provider: form.provider, max_results: max, timeout_seconds: timeout, proxy_url: form.proxy_url, ...keys, clear_keys: clearKeys };
    };
    const run = async action => {
        setBusy(action); setError(null); setProbe(null);
        try {
            const body = payload();
            if (action === 'save') {
                const saved = await api.put('/config/web-search', body);
                resource.setData(saved);
                toastSuccess(tr('saved'));
            } else {
                setProbe(await api.post('/config/web-search/test', { ...body, query }));
            }
        } catch (e) { setError(e); } finally { setBusy(''); }
    };
    if (!canRead) return <PermissionBanner permission="config:read" />;
    if (resource.loading) return <LoadingBlock />;
    if (resource.error) return <><ErrorBanner error={resource.error} /><Button onClick={() => resource.reload()}>{tr('retry')}</Button></>;
    const provider = form.provider;
    const keyField = `${provider}_api_key`;
    const keySet = form[`${provider}_key_set`];
    return (
        <SectionCard title={tr('title')} description={tr('description')} className="settings-web-search-panel">
            <div className="settings-vision-toggle">
                <Space wrap>
                    <Switch checked={form.enabled} disabled={locked} onChange={value => update('enabled', value)} aria-label={tr('enabled')} />
                    <Text strong>{tr('enabled')}</Text>
                    <Tag color={resource.data?.enabled ? 'green' : 'grey'}>{tr(resource.data?.enabled ? 'active' : 'inactive')}</Tag>
                </Space>
                <Hint>{tr('globalHint')}</Hint>
            </div>
            <div className="settings-vision-grid" style={{ marginTop: 20 }}>
                <div className="settings-field">
                    <Text id="web-search-provider-label" type="tertiary" size="small">{tr('provider')}</Text>
                    <Select aria-labelledby="web-search-provider-label" value={provider} disabled={locked} style={{ width: '100%' }}
                        onChange={value => update('provider', value)} optionList={providers.map(value => ({ value, label: `${names[value]} · ${tr(value === 'duckduckgo' ? 'noKey' : value === 'keenable' ? 'optionalKey' : 'needsKey')}` }))} />
                </div>
                <label className="settings-field">
                    <Text type="tertiary" size="small">{tr('maxResults')}</Text>
                    <Input value={String(form.max_results)} inputMode="numeric" disabled={locked} onChange={v => update('max_results', v)} />
                </label>
                <label className="settings-field">
                    <Text type="tertiary" size="small">{tr('timeout')}</Text>
                    <Input value={String(form.timeout_seconds)} inputMode="numeric" disabled={locked} onChange={v => update('timeout_seconds', v)} />
                </label>
                {provider !== 'duckduckgo' && <div className="settings-field settings-field-wide">
                    <label className="settings-field">
                        <Text type="tertiary" size="small">{names[provider]} {provider === 'deepseek' ? 'Search API Key' : 'API Key'}</Text>
                        <Input mode="password" autoComplete="new-password" disabled={locked || clearKeys.includes(provider)} value={keys[keyField] || ''}
                            placeholder={tr(keySet ? 'keyPlaceholder' : 'enterKey')} onChange={v => { setKeys(prev => ({ ...prev, [keyField]: v })); setProbe(null); }} />
                    </label>
                    <Space wrap>
                        <Tag color={keySet ? 'green' : 'grey'}>{tr(keySet ? 'keySet' : provider === 'keenable' ? 'keylessActive' : 'keyMissing')}</Tag>
                        {keySet && <Button size="small" disabled={locked} onClick={() => { setClearKeys(prev => prev.includes(provider) ? prev.filter(v => v !== provider) : [...prev, provider]); setProbe(null); }}>
                            {tr(clearKeys.includes(provider) ? 'undoClear' : 'clearKey')}
                        </Button>}
                    </Space>
                    {provider === 'deepseek' && <Hint>{tr('deepseekHint')}</Hint>}
                    {provider === 'keenable' && <Hint>{tr('keenableHint')}</Hint>}
                </div>}
                <label className="settings-field settings-field-wide">
                    <Text type="tertiary" size="small">{tr('proxy')}</Text>
                    <Input aria-label={tr('proxy')} mode="password" autoComplete="new-password" disabled={locked} value={form.proxy_url} onChange={v => update('proxy_url', v)} placeholder="http://host:port / socks5://host:port" />
                    <Hint>{tr('proxyHint')}</Hint>
                </label>
            </div>
            <Banner type="info" bordered closeIcon={null} description={tr(provider === 'duckduckgo' ? 'ddgHint' : 'keyHint')} style={{ marginTop: 16 }} />
            <Space wrap style={{ marginTop: 20 }}>
                <Button theme="solid" disabled={locked || !changed} loading={busy === 'save'} onClick={() => run('save')}>{tr('save')}</Button>
                {!canWrite && <Text type="tertiary">{tr('readOnly')}</Text>}
            </Space>
            <div className="settings-subsection">
                <Text strong className="settings-subsection-title">{tr('testTitle')}</Text>
                <Hint>{tr('testHint')}</Hint>
                <label className="settings-field" style={{ marginTop: 12 }}>
                    <Text type="tertiary" size="small">{tr('query')}</Text>
                    <Input value={query} disabled={locked} onChange={v => { setQuery(v); setProbe(null); }} />
                </label>
                <Button disabled={locked || !query.trim()} loading={busy === 'test'} onClick={() => run('test')} style={{ marginTop: 12 }}>{tr('test')}</Button>
                <ErrorBanner error={error} />
                {probe && <div className="settings-probe-result" aria-live="polite">
                    <Banner type={probe.success ? 'success' : 'danger'} closeIcon={null} description={probe.success ? `${tr('testSuccess')} · ${probe.latency_ms} ms · ${probe.response?.results?.length || 0} ${tr('resultCount')}` : probe.error} />
                    {probe.response?.results?.length === 0 && <Hint>{tr('empty')}</Hint>}
                    {probe.response?.results?.map((result, i) => <div key={`${result.url}-${i}`} className="settings-search-result">
                        <a href={/^https?:\/\//i.test(result.url) ? result.url : undefined} target="_blank" rel="noopener noreferrer">{result.title || result.url}</a>
                        <Text type="tertiary" size="small" style={{ display: 'block', overflowWrap: 'anywhere' }}>{result.url}</Text>
                        <p>{result.snippet}</p>
                    </div>)}
                </div>}
            </div>
        </SectionCard>
    );
}
