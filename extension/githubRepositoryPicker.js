'use strict';
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const path = require('node:path');
const fs = require('node:fs');

async function cloneGitHubRepository(vscode) {
    const session = await vscode.authentication.getSession('github', ['repo'], { createIfNone: true });
    if (!session) return;
    const repositories = [];
    for (let page = 1; ; page++) {
        const response = await fetch('https://api.github.com/user/repos?sort=full_name&per_page=100&page=' + page, {
            headers: { Authorization: 'Bearer ' + session.accessToken, Accept: 'application/vnd.github+json' },
            redirect: 'error',
            signal: AbortSignal.timeout(30000)
        });
        if (!response.ok) throw Error('GitHub repository listing failed (HTTP ' + response.status + ').');
        const items = await response.json();
        for (const repo of items) {
            if (/^[\w-]+\/[\w.-]+$/.test(repo.full_name)) {
                repositories.push({ label: repo.full_name, defaultBranch: repo.default_branch, description: repo.private ? 'Private' : 'Public' });
            }
        }
        if (!items.length || !/;\s*rel="next"/.test(response.headers.get('link') || '')) break;
    }
    if (!repositories.length) throw Error('No repositories are accessible to this GitHub account.');
    const repo = await vscode.window.showQuickPick(repositories, { title: 'Choose a GitHub repository to clone' });
    if (!repo) return;
    const branches = [];
    for (let page = 1; ; page++) {
        const response = await fetch('https://api.github.com/repos/' + repo.label + '/branches?per_page=100&page=' + page, {
            headers: { Authorization: 'Bearer ' + session.accessToken }, redirect: 'error', signal: AbortSignal.timeout(30000)
        });
        if (!response.ok) throw Error('Could not list branches (HTTP ' + response.status + ').');
        for (const branch of await response.json()) branches.push({ label: branch.name, description: branch.name === repo.defaultBranch ? 'Default' : '' });
        if (!/;\s*rel="next"/.test(response.headers.get('link') || '')) break;
    }
    return cloneSelectedRepository(vscode, {
        repo, branches, name: repo.label.split('/')[1], url: 'https://github.com/' + repo.label + '.git',
        authScope: 'https://github.com/',
        authHeader: 'Authorization: Basic ' + Buffer.from('x-access-token:' + session.accessToken).toString('base64')
    });
}

async function cloneSelectedRepository(vscode, { repo, branches, name, url, authScope, authHeader }) {
    branches.sort((a, b) => Number(b.label === repo.defaultBranch) - Number(a.label === repo.defaultBranch));
    const base = branches.length && await vscode.window.showQuickPick(branches, { title: 'Choose starting branch' });
    if (branches.length && !base) return;
    let newBranch;
    if (base) {
        const action = await vscode.window.showQuickPick(['Use selected branch', 'Create a new branch'], { title: base.label });
        if (!action) return;
        if (action === 'Create a new branch') {
            newBranch = await vscode.window.showInputBox({ prompt: 'New local branch name', validateInput: async name => {
                if (!name || name.startsWith('-') || name.includes('@{') || branches.some(b => b.label === name)) return 'Enter a new branch name.';
                try { await promisify(execFile)('git', ['check-ref-format', '--branch', name], { windowsHide: true }); }
                catch { return 'Invalid Git branch name.'; }
            } });
            if (!newBranch) return;
        }
    }
    const [parent] = (await vscode.window.showOpenDialog({
        canSelectFiles: false, canSelectFolders: true, openLabel: 'Clone into this folder'
    })) || [];
    if (!parent) return;
    if (!name || name === '.' || name === '..' || /[<>:"/\\|?*\x00-\x1f]/.test(name) ||
        /[. ]$/.test(name) || /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(name)) {
        throw Error('This repository name cannot be used as a local folder name.');
    }
    const destination = path.join(parent.fsPath, name);
    if (fs.existsSync(destination)) throw Error('Clone destination already exists. Select it using the local folder picker.');
    if (authScope === url) {
        const { stdout } = await promisify(execFile)('git', ['ls-remote', '--get-url', '--', url], { cwd: parent.fsPath, windowsHide: true });
        if (stdout.trim() !== url) throw Error('A Git URL rewrite changes the selected Azure Repos destination. Remove the matching rewrite to clone.');
    }
    try {
        await vscode.window.withProgress({ location: vscode.ProgressLocation.Notification, title: 'Cloning ' + repo.label }, () =>
            promisify(execFile)('git', ['clone', ...(base ? ['--branch', base.label] : []), '--', url, destination], {
                cwd: parent.fsPath,
                timeout: 600000, windowsHide: true,
                env: {
                    ...process.env,
                    GIT_TERMINAL_PROMPT: '0',
                    GIT_TRACE_CURL: '0',
                    GIT_CURL_VERBOSE: '0',
                    GIT_CONFIG_COUNT: '3',
                    GIT_CONFIG_KEY_0: 'http.' + authScope + '.extraHeader',
                    GIT_CONFIG_VALUE_0: authHeader,
                    GIT_CONFIG_KEY_1: 'http.followRedirects',
                    GIT_CONFIG_VALUE_1: 'false',
                    GIT_CONFIG_KEY_2: 'credential.helper',
                    GIT_CONFIG_VALUE_2: ''
                }
            }));
    } catch {
        throw Error('Git could not clone ' + repo.label + '. Check installation, repository access, network access, and the destination folder.');
    }
    if (newBranch) {
        try { await promisify(execFile)('git', ['-C', destination, 'switch', '--track', '-c', newBranch, 'refs/remotes/origin/' + base.label], { windowsHide: true }); }
        catch { throw Error('Cloned into ' + destination + ' but could not create the new branch.'); }
    }
    return destination;
}
module.exports = { cloneGitHubRepository, cloneSelectedRepository };
