'use strict';
const fs = require('node:fs');
const crypto = require('node:crypto');
const { assertPathWithinWorkspace } = require('./pathUtils');

class AiFindingReview {
    constructor(vscode, state, resolveRoot) {
        this.vscode = vscode;
        this.state = state;
        this.resolveRoot = resolveRoot;
    }

    snapshot(item) {
        if (!this.vscode.workspace.isTrusted || !item || item.isHistorical || item.sourceClassification !== 'AI_CANDIDATE') return null;
        const root = this.resolveRoot(item.repositoryRoot);
        const file = root && assertPathWithinWorkspace(item.filePath, root);
        if (!file || !fs.existsSync(file) || !fs.statSync(file).isFile() || fs.statSync(file).size > 512 * 1024) return null;
        const digest = crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
        if (item.rawSourceReference?.sha256 && digest !== item.rawSourceReference.sha256) return null;
        const binding = JSON.stringify([item.findingId, item.findingFingerprint, item.lastSeenScanId, file, item.line, item.ruleId, item.evidence, digest]);
        return { file, binding: crypto.createHash('sha256').update(binding).digest('hex') };
    }

    confirmed(item) {
        const current = this.snapshot(item);
        return Boolean(current && this.state.get('gcac.review.' + item.findingId) === current.binding);
    }

    async request(item) {
        const current = this.snapshot(item);
        if (!current) throw Error('The finding source is unavailable or has changed. Select its repository and scan again.');
        if (this.confirmed(item)) return true;
        const { window, workspace, Uri, Range } = this.vscode;
        const document = await workspace.openTextDocument(Uri.file(current.file));
        const index = Number(item.line) - 1;
        if (document.isDirty || !Number.isInteger(index) || index < 0 || index >= document.lineCount)
            throw Error('Save the source and scan again to review the reported line.');
        await window.showTextDocument(document, { preview: false, selection: new Range(index, 0, index, document.lineAt(index).text.length) });
        const action = 'Confirm finding and continue';
        const answer = await window.showWarningMessage('Does the current source confirm this AI finding?', {
            modal: true, detail: item.filePath + ':' + item.line + '  ' + item.ruleId + '\n\n' + document.lineAt(index).text + '\n\n' + item.evidence
        }, action);
        if (answer !== action) return false;
        if (document.isDirty || this.snapshot(item)?.binding !== current.binding) throw Error('Source changed during review. Review the current source again.');
        await this.state.update('gcac.review.' + item.findingId, current.binding);
        return true;
    }
}
module.exports = { AiFindingReview };
