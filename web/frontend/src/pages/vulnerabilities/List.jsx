/** 漏洞列表：服务端分页表格 + 行内操作 + 多选。 */
import { Button, Dropdown, Select, Tag, Typography } from '@douyinfe/semi-ui';
import { formatDateTime } from '../../lib/format';
import { DataTable, SeverityTag, StatusTag } from '../../components/ui';
import { PAGE_SIZE_OPTIONS, shortId, sortOptions, statusText, targetText } from './shared';

const { Text } = Typography;

function SourceCell({ record }) {
    const tags = [record.conversation_tag, record.task_tag].filter(Boolean);
    if (tags.length) {
        return (
            <span className="vulnerability-source-tags">
                {tags.map(tag => (
                    <Tag key={tag} size="small" color="blue" type="light">{tag}</Tag>
                ))}
            </span>
        );
    }
    if (record.conversation_id) {
        return (
            <Text type="tertiary" className="vulnerability-inline-code" title={record.conversation_id}>
                {shortId(record.conversation_id, 10)}
            </Text>
        );
    }
    return <Text type="tertiary">—</Text>;
}

export default function VulnTable({
    t, data, projectNames, loading, page, pageSize, total, selection, onSelectionChange,
    onOpen, onEdit, onArchive, onDelete, onDownload, sort, onSort, canWrite, canDelete,
    onPageChange, onPageSizeChange, toolbar, onRefresh
}) {
    const columns = [
        {
            title: t('vulnerabilityPage.tableTitle', null, '漏洞名称'),
            dataIndex: 'title',
            ellipsis: true,
            render: (_, record) => {
                const metaText = [
                    record.type || '—',
                    record.project_id && projectNames?.[record.project_id] ? projectNames[record.project_id] : '',
                    record.case_id ? t('vulnerabilityPage.mergedRecord', null, '已归并') : '',
                    record.assessment_id ? t('vulnerabilityPage.assessmentTask', null, '深度测评') : '',
                    record.archived ? t('projects.statusArchived', null, '已归档') : ''
                ].filter(Boolean).join(' · ');
                return (
                    <div className="vulnerability-title-cell">
                        <span className="vulnerability-title-text" title={record.title}>{record.title || '—'}</span>
                        <span className="vulnerability-title-meta" title={metaText}>{metaText}</span>
                    </div>
                );
            }
        },
        {
            title: t('vulnerabilityPage.tableSeverity', null, '严重度'),
            dataIndex: 'severity',
            width: 92,
            render: severity => <SeverityTag severity={severity} />
        },
        {
            title: t('vulnerabilityPage.tableStatus', null, '状态'),
            dataIndex: 'status',
            width: 96,
            render: status => <StatusTag status={status} label={statusText(t, status)} />
        },
        {
            title: t('vulnerabilityPage.detailTarget', null, '目标 / 宿主'),
            dataIndex: 'target',
            width: 210,
            ellipsis: true,
            render: (_, record) => {
                const target = targetText(record);
                const host = Array.isArray(record.targets) && record.targets.length
                    ? record.targets.map(item => item?.host).filter(Boolean).join(', ')
                    : '';
                return (
                    <div className="vulnerability-target-cell">
                        <span className="vulnerability-target-text" title={target || host}>{target || host || '—'}</span>
                        {target && host && host !== target ? (
                            <span className="vulnerability-target-host" title={host}>{host}</span>
                        ) : null}
                    </div>
                );
            }
        },
        {
            title: t('vulnerabilityPage.tableSource', null, '来源'),
            dataIndex: 'conversation_tag',
            width: 150,
            render: (_, record) => <SourceCell record={record} />
        },
        {
            title: t('vulnerabilityPage.tableDate', null, '创建时间'),
            dataIndex: 'created_at',
            width: 168,
            render: value => <span className="vulnerability-time">{formatDateTime(value)}</span>
        },
        {
            title: t('vulnerabilityPage.tableActions', null, '操作'),
            dataIndex: 'id',
            width: canWrite ? 240 : 180,
            render: (_, record) => (
                <div className="vulnerability-row-actions">
                    <Button size="small" theme="borderless" onClick={event => { event.stopPropagation(); onOpen(record.id); }}>
                        {t('vulnerabilityPage.rowView', null, '详情')}
                    </Button>
                    <span onClick={event => event.stopPropagation()}>
                        <Dropdown trigger="click" clickToHide menu={[
                            { node: 'item', name: t('vulnerabilityDownload.markdown'), onClick: () => onDownload(record, 'md') },
                            { node: 'item', name: t('vulnerabilityDownload.word'), onClick: () => onDownload(record, 'docx') }
                        ]}>
                            <Button size="small" theme="borderless">{t('vulnerabilityPage.tableDownload', null, '下载')}</Button>
                        </Dropdown>
                    </span>
                    {canWrite && (
                        <Button
                            size="small"
                            theme="borderless"
                            onClick={event => { event.stopPropagation(); onEdit(record); }}
                        >
                            {t('common.edit', null, '编辑')}
                        </Button>
                    )}
                    {canWrite && !record.project_archived && (
                        <Button
                            size="small"
                            theme="borderless"
                            onClick={event => { event.stopPropagation(); onArchive(record); }}
                        >
                            {record.archived ? t('projects.restore', null, '恢复') : t('projects.archiveProject', null, '归档')}
                        </Button>
                    )}
                    {canDelete && (
                        <Button
                            size="small"
                            theme="borderless"
                            type="danger"
                            onClick={event => { event.stopPropagation(); onDelete(record); }}
                        >
                            {t('common.delete', null, '删除')}
                        </Button>
                    )}
                </div>
            )
        }
    ];

    const tableToolbar = toolbar ? (
        <div className="vulnerability-table-toolbar">
            {toolbar}
            <Select
                className="vulnerability-sort-select"
                size="small"
                value={sort}
                optionList={sortOptions(t)}
                onChange={value => onSort(value || '')}
            />
        </div>
    ) : null;

    const scrollX = (canDelete ? 48 : 0) + 356 + 92 + 96 + 210 + 150 + 168 + (canWrite ? 240 : 180);

    return (
        <DataTable
            columns={columns}
            dataSource={Array.isArray(data) ? data : []}
            loading={loading}
            rowKey="id"
            toolbar={tableToolbar}
            onRefresh={onRefresh}
            emptyText={t('vulnerabilityPage.noRecords', null, '暂无漏洞记录')}
            scroll={{ x: scrollX }}
            rowSelection={canDelete ? {
                width: 48,
                selectedRowKeys: selection,
                onChange: keys => onSelectionChange(Array.isArray(keys) ? keys : [])
            } : undefined}
            onRow={record => ({
                onClick: event => {
                    if (event.target?.closest?.('button, a, input, label, .semi-checkbox')) return;
                    onOpen(record.id);
                }
            })}
            pagination={{
                currentPage: page,
                pageSize,
                total: Number(total) || 0,
                showSizeChanger: true,
                pageSizeOpts: PAGE_SIZE_OPTIONS,
                onPageChange: nextPage => onPageChange(Number(nextPage)),
                onPageSizeChange: nextSize => onPageSizeChange(Number(nextSize))
            }}
        />
    );
}
