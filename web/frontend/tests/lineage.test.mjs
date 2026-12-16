import assert from 'node:assert/strict';
import test from 'node:test';
import { installDomMutationSafety } from '../src/lib/dom-safety.js';
import { foldDagRecords, groupDagRecords, layoutDag } from '../src/pages/graph/dagLayout.js';
import { buildGraphSvg, cleanXmlText, wrapCardLines } from '../src/pages/graph/graphExport.js';
import { makeLineage, readLineage } from '../src/pages/graph/lineage.js';

test('historical discovered_on links retain the originating asset in the results reader', () => {
    const nodes = [{id:'asset',type:'target'}, {id:'record',type:'finding'}, {id:'result',type:'vulnerability'}];
    const legacy = {source:'record',target:'asset',type:'discovered_on'};
    const graph = makeLineage(nodes,[legacy,{source:'record',target:'result',type:'links_vuln'}],true);
    const view = readLineage(graph,'result',false,false);
    const {boxes} = layoutDag(view.nodes,view.links);
    assert.ok(boxes.get('asset').x < boxes.get('record').x && boxes.get('record').x < boxes.get('result').x);
    assert.equal(legacy.source,'record');
});

test('feedback edges terminate and preserve both sources and all recorded link types', () => {
    const nodes = ['root','a','b','result','unrelated'].map(id => ({id,kind:id === 'result' ? 'finding' : 'fact'}));
    const edges = [['root','a'],['a','b'],['b','a'],['a','result'],['b','result']].map(([source,target]) => ({source,target}));
    const result = readLineage(makeLineage(nodes,edges), 'result', false, false);
    const {boxes,feedback} = layoutDag(result.nodes,result.links);
    assert.equal(feedback.size,1);
    assert.equal(boxes.size,4);
    for (const e of result.links) {
        if (!feedback.has(e)) assert.ok(boxes.get(e.source).x < boxes.get(e.target).x);
    }
    assert.equal(result.links.length,5);
});

test('project review status is independent of direct and indirect relationship confidence', () => {
    const nodes = ['s','f','p','x','unknown'].map(id => ({id,type:['p','x','unknown'].includes(id) ? 'vulnerability' : 'finding',
        confidence:'confirmed', vulnerability_status: {p:'open',x:'false_positive'}[id]}));
    const edges = [['s','f'],['f','p'],['f','x'],['s','unknown']].map(([source,target]) => ({source,target,confidence:source === 'f' ? 'tentative' : 'confirmed'}));
    const result = readLineage(makeLineage(nodes,edges,true), 's', true, false);
    assert.deepEqual(result.nodes.map(n => n.id), ['s','p']);
    assert.equal(result.nodes.find(n => n.id === 'p').group,'待确认');
    assert.deepEqual(result.links, [{source:'s',target:'p',label:'经 1 项',indirect:true,tentative:true}]);
});

test('folding identical evidence branches preserves endpoints, states and parallel link counts', () => {
    const source = Array.from({length:24},(_,i) => ({id:'n'+i,kind:'fact',state:i === 23 ? 'inferred' : 'observed'}));
    const nodes = [...source,{id:'root',kind:'goal'},{id:'v',kind:'finding',result:true}];
    const links = source.flatMap(n => [{source:'root',target:n.id,label:'产出'}, {source:n.id,target:'v',label:'支持',tentative:n.id === 'n22'}]);
    const groups = groupDagRecords(nodes,links);
    assert.equal(groups.length,1);
    assert.equal(groups[0].members.length,22);
    const folded = foldDagRecords(nodes,links,groups,new Set());
    assert.equal(folded.nodes.length,5);
    assert.equal(folded.links.find(e => e.target === groups[0].id).count,22);
    assert.equal(folded.links.find(e => e.source === groups[0].id).count,22);
    assert.deepEqual(foldDagRecords(nodes,links,groups,new Set([groups[0].id])),{nodes,links});
});

test('localized lineage reader preserves verdict grouping while translating edge and hop labels', () => {
    const dict = {
        'graph.verdicts.confirmed': 'Confirmed',
        'graph.verdicts.reported': 'Awaiting review',
        'graph.relations.supports': 'supports',
        'graph.viaCount': 'via {{count}}'
    };
    const t = (key, vars, fallback) => {
        const raw = dict[key];
        if (!raw) return fallback;
        return vars ? raw.replace(/\{\{\s*(\w+)\s*\}\}/g, (_, k) => String(vars[k])) : raw;
    };
    const nodes = [
        { id: 'step:1', kind: 'step', title: 'Inspect export' },
        { id: 'fact:1', kind: 'fact', title: 'Sample payload' },
        { id: 'finding:1', kind: 'finding', state: 'reported', title: 'Sensitive field exposed' }
    ];
    const edges = [
        { source: 'step:1', target: 'fact:1', relation: 'produces' },
        { source: 'fact:1', target: 'finding:1', relation: 'supports' }
    ];
    const lineage = makeLineage(nodes, edges, false, t);
    assert.equal(lineage.byId.get('finding:1').status, 'Awaiting review');
    assert.equal(lineage.byId.get('finding:1').group, '待确认');
    const focused = readLineage(lineage, 'step:1', true, false, t);
    assert.equal(focused.outcomes.pending, 1);
    assert.equal(focused.links.find(l => l.indirect)?.label, 'via 1');
});

test('standalone SVG export sanitizes control characters, wraps long titles and follows dark mode', () => {
    assert.equal(cleanXmlText('nmap\u0007\u0000scan'), 'nmapscan');
    const wrapped = wrapCardLines('GET /api/v1/internal/admin/export-records?include_archived=true&format=json', 24, 3);
    assert.ok(wrapped.length >= 2 && wrapped.length <= 3);
    const { xml, width, height } = buildGraphSvg({
        dark: true,
        label: 'Relationship diagram',
        nodes: [
            { id: 'goal', x: 32, y: 32, width: 232, height: 108, category: 'Goal', title: 'Target <alpha> & "beta"\u0007', color: '#356bd8', anchor: true },
            { id: 'step:1', x: 372, y: 32, width: 232, height: 108, category: 'Exploration intent', status: 'Confirmed', title: 'Verify auth boundary', color: '#087d80', selected: true }
        ],
        edges: [
            { source: 'goal', target: 'step:1', label: 'plans', tone: 'evidence', active: true }
        ]
    });
    assert.ok(width > 500 && height > 150);
    assert.ok(xml.includes('fill="#141923"'));
    assert.ok(xml.includes('Target &lt;alpha&gt; &amp; &quot;beta&quot;'));
    assert.ok(!xml.includes('\u0007'));
    assert.ok(xml.includes('marker-end="url(#csai-arrow-1)"'));
});

test('DOM mutation safety tolerates reparented or detached translated text nodes without breaking normal mutations', () => {
    class FakeNode {
        constructor(nodeName) {
            this.nodeName = nodeName;
            this.parentNode = null;
            this.childNodes = [];
        }
        contains(target) {
            for (let cur = target; cur; cur = cur.parentNode) {
                if (cur === this) return true;
            }
            return false;
        }
        appendChild(child) {
            if (child.parentNode) child.parentNode.removeChild(child);
            child.parentNode = this;
            this.childNodes.push(child);
            return child;
        }
        removeChild(child) {
            const idx = this.childNodes.indexOf(child);
            if (idx === -1) throw new Error('NotFoundError');
            this.childNodes.splice(idx, 1);
            child.parentNode = null;
            return child;
        }
        insertBefore(newNode, ref) {
            if (!ref) return this.appendChild(newNode);
            const idx = this.childNodes.indexOf(ref);
            if (idx === -1) throw new Error('NotFoundError');
            if (newNode.parentNode) newNode.parentNode.removeChild(newNode);
            newNode.parentNode = this;
            this.childNodes.splice(idx, 0, newNode);
            return newNode;
        }
    }
    const prevNode = globalThis.Node;
    globalThis.Node = FakeNode;
    try {
        installDomMutationSafety();
        const span = new FakeNode('SPAN');
        const font = new FakeNode('FONT');
        const wrappedText = new FakeNode('#text');
        const detachedText = new FakeNode('#text');
        span.appendChild(font);
        font.appendChild(wrappedText);

        const badge = new FakeNode('SMALL');
        span.insertBefore(badge, wrappedText);
        assert.deepEqual(span.childNodes, [badge, font]);

        span.removeChild(wrappedText);
        assert.deepEqual(span.childNodes, [badge]);
        assert.equal(span.removeChild(detachedText), detachedText);
    } finally {
        globalThis.Node = prevNode;
    }
});
