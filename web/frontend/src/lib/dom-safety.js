/**
 * 防御浏览器内置网页翻译（Chrome/Edge <font> 包裹、Firefox 文本节点合并）或扩展改写 DOM 后，
 * React 协调阶段调用 removeChild / insertBefore 抛出 NotFoundError 导致整棵应用卸载为空白页。
 */
export function installDomMutationSafety() {
    if (typeof Node === 'undefined' || Node.prototype.__csaiDomSafe) return;
    const nativeRemoveChild = Node.prototype.removeChild;
    const nativeInsertBefore = Node.prototype.insertBefore;

    Node.prototype.removeChild = function removeChildSafe(child) {
        if (child && child.parentNode !== this) {
            if (child.parentNode && this.contains(child)) {
                let parent = child.parentNode;
                nativeRemoveChild.call(parent, child);
                while (parent && parent !== this && parent.nodeName === 'FONT' && !parent.childNodes.length) {
                    const upper = parent.parentNode;
                    if (upper) nativeRemoveChild.call(upper, parent);
                    parent = upper;
                }
                return child;
            }
            return child;
        }
        return nativeRemoveChild.call(this, child);
    };

    Node.prototype.insertBefore = function insertBeforeSafe(newNode, referenceNode) {
        if (referenceNode && referenceNode.parentNode !== this) {
            if (this.contains(referenceNode)) {
                let anchor = referenceNode;
                while (anchor.parentNode && anchor.parentNode !== this) {
                    anchor = anchor.parentNode;
                }
                if (anchor.parentNode === this) {
                    return nativeInsertBefore.call(this, newNode, anchor);
                }
            }
            return this.appendChild(newNode);
        }
        return nativeInsertBefore.call(this, newNode, referenceNode);
    };

    Object.defineProperty(Node.prototype, '__csaiDomSafe', { value: true });
}
