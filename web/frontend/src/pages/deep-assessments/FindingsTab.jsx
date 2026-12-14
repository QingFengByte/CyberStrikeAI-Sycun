/** 关联漏洞：本测评登记的问题列表、AI 同根因自动归并案件与单漏洞溯源证据包导出。 */
import { useState } from 'react';
import { Button, Space, Tag, Typography } from '@douyinfe/semi-ui';
import { api, downloadFile } from '../../lib/http';
import { useT } from '../../lib/i18n';
import { useAuth } from '../../lib/auth';
import { useResource } from '../../components/hooks';
import {
    SectionCard, DataTable, ErrorBanner, SeverityTag, KeyValueList, JsonViewer,
    MarkdownView, toastError, toastSuccess, Drawer
} from '../../components/ui';
import { formatDateTime } from '../../lib/format';
import { PERM_WRITE, truncateText } from './labels';

const { Text, Paragraph } = Typography;

const VULN_STATUS = {
    open: '待处理',
    confirmed: '已确认',
    fixed: '已修复',
    false_positive: '误报',
    ignored: '已忽略'
};

export default function FindingsTab({ id, task, reloadToken }) {
    const t = useT();
    const { hasPermission } = useAuth();
    const [offset, setOffset] = useState(0);
    const [detail, setDetail] = useState(null);
    const [detailLoading, setDetailLoading] = useState(false);
    const [consolidating, setConsolidating] = useState(false);
    const [exportingId, setExportingId] = useState('');
    const [selectedCase, setSelectedCase] = useState(null);

    const canConsolidate = hasPermission(PERM_WRITE)
        && hasPermission('vulnerability:write')
        && hasPermission('agent:execute')
        && !task?.archived;

    const resource = useResource(
        () => api.get(`/deep-assessments/${id}/vulnerabilities`, { limit: 20, offset }),
        [id, offset, reloadToken]
    );
    const data = resource.data;
    const findings = data?.vulnerabilities || [];
    const cases = Array.isArray(data?.cases) ? data.cases : [];
    const distinctTotal = data?.distinct_total ?? findings.length;
    const rawTotal = data?.raw_total ?? data?.total ?? findings.length;

    const openDetail = async record => {
        setDetailLoading(true);
        try {
            const payload = await api.get(`/deep-assessments/${id}/vulnerabilities/${record.id}`);
            setDetail(payload);
        } catch (error) {
            toastError(error, '读取漏洞详情失败');
        } finally {
            setDetailLoading(false);
        }
    };

    const runConsolidation = async () => {
        setConsolidating(true);
        try {
            const res = await api.post(`/deep-assessments/${id}/vulnerabilities/consolidate`, {});
            toastSuccess(res?.summary || `已完成同根因核对（独立漏洞 ${res?.distinct_total ?? distinctTotal} 个）`);
            resource.reload();
        } catch (error) {
            toastError(error, 'AI 自动归并失败');
        } finally {
            setConsolidating(false);
        }
    };

    const exportFindingMarkdown = async (findingId, e) => {
        e?.stopPropagation?.();
        setExportingId(findingId);
        try {
            const name = await downloadFile(`/deep-assessments/${id}/vulnerabilities/${encodeURIComponent(findingId)}/export`, {
                filename: `finding-${findingId}.md`
            });
            toastSuccess(`已导出 ${name}`);
        } catch (error) {
            toastError(error, '导出漏洞报告失败');
        } finally {
            setExportingId('');
        }
    };

    const vuln = detail?.vulnerability || null;

    const columns = [
        {
            title: '漏洞标题',
            dataIndex: 'title',
            ellipsis: true,
            render: (value, record) => (
                <div className="assessment-list-name">
                    <div className="assessment-finding-head">
                        <Text strong ellipsis={{ showTooltip: true }} className="assessment-finding-title">{`#${String(record.id).slice(0, 8)} ${value || record.id}`}</Text>
                        {record.case_id ? <Tag size="small" color="purple" className="assessment-finding-tag">已归并案件</Tag> : null}
                    </div>
                    {record.target ? <Text type="tertiary" size="small" className="assessment-ellipsis" title={record.target}>{record.target}</Text> : null}
                </div>
            )
        },
        {
            title: '严重级别',
            dataIndex: 'severity',
            width: 92,
            render: value => <SeverityTag severity={value} />
        },
        {
            title: t('deepAssessments.status', null, '状态'),
            dataIndex: 'status',
            width: 92,
            render: value => <Tag size="small">{VULN_STATUS[value] || value || '—'}</Tag>
        },
        {
            title: '来源意图',
            dataIndex: 'assessment_step_title',
            width: 176,
            ellipsis: true,
            render: (value, record) => {
                const text = value || record.assessment_step_id || '—';
                return <span className="assessment-cell-ellipsis" title={text === '—' ? undefined : text}>{text}</span>;
            }
        },
        {
            title: '登记时间',
            dataIndex: 'created_at',
            width: 164,
            render: value => formatDateTime(value)
        },
        {
            title: '操作',
            width: 176,
            render: (_, record) => (
                <Space spacing={4}>
                    <Button size="small" theme="borderless" onClick={e => { e.stopPropagation(); openDetail(record); }} loading={detailLoading}>
                        详情
                    </Button>
                    <Button
                        size="small"
                        theme="borderless"
                        loading={exportingId === record.id}
                        onClick={e => exportFindingMarkdown(record.id, e)}
                    >
                        导出 MD
                    </Button>
                </Space>
            )
        }
    ];

    const caseColumns = [
        {
            title: '独立根因案件',
            dataIndex: 'title',
            ellipsis: true,
            render: (val, row) => (
                <div className="assessment-list-name">
                    <Text strong ellipsis={{ showTooltip: true }}>{val}</Text>
                    <Text size="small" type="tertiary" ellipsis={{ showTooltip: true }}>{row.reason}</Text>
                </div>
            )
        },
        {
            title: '统一评级',
            dataIndex: 'severity',
            width: 100,
            render: val => val ? <SeverityTag severity={val} /> : <Tag size="small">待定级</Tag>
        },
        {
            title: '归并成员数',
            width: 110,
            render: (_, row) => <Tag size="small" color="purple">{`${(row.member_ids || []).length} 条上报`}</Tag>
        },
        {
            title: '统一报告',
            width: 120,
            render: (_, row) => (
                <Button size="small" theme="borderless" onClick={() => setSelectedCase(row)}>
                    {row.report_markdown ? `查看报告 (v${row.report_version})` : '查看案件'}
                </Button>
            )
        }
    ];

    return (
        <div className="assessment-tab">
            {cases.length > 0 ? (
                <SectionCard
                    title={`同根因漏洞归并案件（${cases.length} 组）`}
                    description="保留每条原始上报与回执不变，将同一后端处理器/参数根因的多条发现聚合为独立漏洞案件。"
                >
                    <DataTable columns={caseColumns} dataSource={cases} rowKey="id" pagination={false} scroll={{ x: 720 }} />
                </SectionCard>
            ) : null}

            <SectionCard
                title={t('deepAssessments.findings', null, '关联漏洞')}
                description="已登记的发现仍需要独立复现；支持一键按共同根因归并并导出含 Mermaid 证据溯源图的单漏洞 Markdown。"
                extra={(
                    <Space>
                        <Tag color="red">{`独立根因漏洞 · ${distinctTotal}`}</Tag>
                        <Tag color="grey">{`原始上报记录 · ${rawTotal}`}</Tag>
                        {canConsolidate ? (
                            <Button
                                size="small"
                                theme="light"
                                type="primary"
                                loading={consolidating}
                                disabled={rawTotal < 2}
                                onClick={runConsolidation}
                            >
                                AI 自动归并
                            </Button>
                        ) : null}
                        <Button size="small" onClick={() => resource.reload()} loading={resource.loading}>刷新</Button>
                    </Space>
                )}
            >
                <ErrorBanner error={resource.error} onRetry={() => resource.reload()} />
                <DataTable
                    columns={columns}
                    dataSource={findings}
                    rowKey="id"
                    loading={resource.loading}
                    pagination={false}
                    scroll={{ x: 1120 }}
                    onRow={record => ({ onClick: () => openDetail(record), style: { cursor: 'pointer' } })}
                    emptyText="暂未登记漏洞。"
                />
                <div className="assessment-pager">
                    <Space>
                        <Button size="small" disabled={offset === 0} onClick={() => setOffset(value => Math.max(0, value - 20))}>
                            {t('deepAssessments.previous', null, '上一页')}
                        </Button>
                        <Text type="tertiary">共 {data?.total ?? 0} 条</Text>
                        <Button size="small" disabled={!data?.has_more} onClick={() => setOffset(value => value + 20)}>
                            {t('deepAssessments.next', null, '下一页')}
                        </Button>
                    </Space>
                </div>
            </SectionCard>

            <Drawer
                visible={Boolean(detail)}
                onCancel={() => setDetail(null)}
                title={vuln ? `#${String(vuln.id).slice(0, 8)} ${vuln.title || '漏洞详情'}` : '漏洞详情'}
                width={700}
                footer={vuln ? (
                    <div className="assessment-form-actions">
                        <Button onClick={() => setDetail(null)}>关闭</Button>
                        <Button
                            theme="solid"
                            type="primary"
                            loading={exportingId === vuln.id}
                            onClick={e => exportFindingMarkdown(vuln.id, e)}
                        >
                            导出单漏洞 Markdown（含 Mermaid 溯源图）
                        </Button>
                    </div>
                ) : null}
            >
                {vuln ? (
                    <div className="assessment-drawer">
                        <KeyValueList
                            columns={2}
                            items={[
                                { label: '严重级别', value: <SeverityTag severity={vuln.severity} /> },
                                { label: t('deepAssessments.status', null, '状态'), value: VULN_STATUS[vuln.status] || vuln.status },
                                { label: '类型', value: vuln.type || '—' },
                                { label: '目标', value: vuln.target || '—' },
                                { label: '来源意图', value: detail.step?.title || vuln.assessment_step_title || vuln.assessment_step_id || '—' },
                                { label: '归并案件', value: vuln.case_title || vuln.case_id || '独立记录' },
                                { label: '登记时间', value: formatDateTime(vuln.created_at) },
                                { label: '漏洞 ID', value: vuln.id }
                            ]}
                        />
                        {[
                            ['描述', vuln.description],
                            ['前置条件', vuln.preconditions],
                            ['复现步骤', vuln.reproduction_steps],
                            ['复现证据', vuln.evidence],
                            ['影响', vuln.impact],
                            ['修复建议', vuln.recommendation],
                            ['复核说明', vuln.retest_notes]
                        ].filter(([, value]) => value).map(([label, value]) => (
                            <section className="assessment-section" key={label}>
                                <Text strong>{label}</Text>
                                <Paragraph className="assessment-pre">{value}</Paragraph>
                            </section>
                        ))}
                        {detail.step ? (
                            <section className="assessment-section">
                                <Text strong>来源意图摘要</Text>
                                <Paragraph className="assessment-pre">{truncateText(detail.step.summary || detail.step.instruction, 600)}</Paragraph>
                            </section>
                        ) : null}
                        <JsonViewer title="原始漏洞记录" value={detail} collapsed />
                    </div>
                ) : null}
            </Drawer>

            <Drawer
                visible={Boolean(selectedCase)}
                onCancel={() => setSelectedCase(null)}
                title={selectedCase?.title || '归并案件统一报告'}
                width={720}
                footer={null}
            >
                {selectedCase ? (
                    <div className="assessment-drawer">
                        <KeyValueList
                            columns={2}
                            items={[
                                { label: '案件 ID', value: selectedCase.id },
                                { label: '统一评级', value: selectedCase.severity ? <SeverityTag severity={selectedCase.severity} /> : '待定级' },
                                { label: '包含成员数', value: `${(selectedCase.member_ids || []).length} 条` },
                                { label: '报告版本', value: `v${selectedCase.report_version || 0}` },
                                { label: '归并理由', value: selectedCase.reason || '—' },
                                { label: '定级依据', value: selectedCase.severity_reason || '—' }
                            ]}
                        />
                        {selectedCase.report_markdown ? (
                            <section className="assessment-section">
                                <MarkdownView content={selectedCase.report_markdown} />
                            </section>
                        ) : (
                            <Paragraph type="tertiary">统一综合报告待生成，各成员原始报告仍独立保留。</Paragraph>
                        )}
                    </div>
                ) : null}
            </Drawer>
        </div>
    );
}
