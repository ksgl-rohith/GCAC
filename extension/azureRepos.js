'use strict';
const { exec, execFile } = require('node:child_process');
const path = require('node:path');
const { promisify } = require('node:util');

const host = 'https://dev.azure.com';
const organizationName = /^[a-z0-9][a-z0-9-]*$/i;

function azureRepository(remote) {
    const match = /^(?:https:\/\/(?:[a-z0-9-]+@)?dev\.azure\.com\/([^/]+)\/([^/]+)\/_git\/([^/]+)|https:\/\/([a-z0-9-]+)\.visualstudio\.com\/(?:DefaultCollection\/)?([^/]+)\/_git\/([^/]+)|git@ssh\.dev\.azure\.com:v3\/([^/]+)\/([^/]+)\/([^/]+))$/i.exec(remote);
    if (!match || /[?#\\\s]/.test(remote)) return null;
    const [organization, project, repository] = match.slice(1).filter(Boolean).map(value => {
        try { return decodeURIComponent(value); } catch { return ''; }
    });
    if (!organizationName.test(organization || '') ||
        [project, repository].some(value => !value || /^\.{1,2}$/.test(value) || /[/\\?#%\x00-\x1f\x7f]/.test(value))) return null;
    return { organization, project, repository };
}

function cloneUrl({ organization, project, repository }) {
    return host + '/' + [organization, project, '_git', repository].map(encodeURIComponent).join('/');
}

async function azureToken() {
    // Windows Azure CLI commonly ships as az.cmd. The command and all arguments are fixed.
    const args = ['account', 'get-access-token', '--resource', '499b84ac-1321-427f-aa17-267ca6975798',
        '--query', 'accessToken', '--output', 'tsv', '--only-show-errors'];
    try {
        const options = { cwd: path.dirname(process.execPath), windowsHide: true, timeout: 30000 };
        const { stdout } = await (process.platform === 'win32'
            ? promisify(exec)('az ' + args.join(' '), options)
            : promisify(execFile)('az', args, options));
        const token = stdout.trim();
        if (/^[\w.-]+$/.test(token)) return token;
    } catch (error) {
        if (error.code === 'ENOENT' || /not recognized/.test(error.stderr || '')) {
            throw Error('Azure Repos requires Azure CLI on the VS Code extension host. Install it, then reload VS Code.');
        }
    }
    throw Error('Sign in with Azure CLI using az login --allow-no-subscriptions in the Azure DevOps organization’s tenant, then retry.');
}

async function selectAzureCredentials(vscode, organization, scope) {
    const method = await vscode.window.showQuickPick(['Microsoft Entra ID via Azure CLI', 'Personal access token (PAT)'],
        { title: 'Sign in to Azure DevOps · ' + organization });
    if (!method) return;
    if (method === 'Microsoft Entra ID via Azure CLI') return azureToken();
    const pat = (await vscode.window.showInputBox({
        title: 'Azure DevOps personal access token',
        prompt: `Enter a PAT for ${organization} with Code (${scope}) access`,
        password: true, ignoreFocusOut: true,
        validateInput: value => /^[A-Za-z0-9]+$/.test(value.trim()) ? undefined : 'Enter the token value.'
    }))?.trim();
    if (pat) return { pat };
}

function azureAuthorization(credentials) {
    return typeof credentials === 'string' ? 'Bearer ' + credentials
        : 'Basic ' + Buffer.from(':' + credentials.pat).toString('base64');
}

async function azureRequest(method, resource, token, body) {
    const url = new URL(host + resource);
    url.searchParams.set('api-version', '7.1');
    let response;
    try {
        response = await fetch(url, {
            method, redirect: 'manual', signal: AbortSignal.timeout(30000),
            headers: { Authorization: azureAuthorization(token), Accept: 'application/json',
                ...(body ? { 'Content-Type': 'application/json' } : {}) },
            body: body ? JSON.stringify(body) : undefined
        });
    } catch {
        throw Error('Could not reach Azure DevOps. Check your network and proxy settings.');
    }
    if ((response.status >= 300 && response.status < 400) || [401, 403].includes(response.status)) {
        throw Error(`Azure DevOps did not authorize this request (HTTP ${response.status}). Check the signed-in identity and organization, or retry with an organization-scoped PAT if allowed.`);
    }
    if (!response.ok) throw Error(`Azure DevOps request failed (HTTP ${response.status}). Check the signed-in tenant and repository permissions.`);
    try {
        return { data: await response.json(), continuation: response.headers.get('x-ms-continuationtoken') };
    } catch {
        throw Error('Azure DevOps returned an unreadable response.');
    }
}

function repositoryApi({ organization, project, repository }) {
    return '/' + encodeURIComponent(organization) + '/' + encodeURIComponent(project) +
        '/_apis/git/repositories/' + encodeURIComponent(repository);
}

const azurePublication = {
    name: 'Azure Repos',
    parse: azureRepository,
    cloneUrl,
    getToken: azureToken,
    gitHeader: token => 'AUTHORIZATION: ' + azureAuthorization(token),
    async lookup(plan, token, request = azureRequest) {
        const query = new URLSearchParams({
            'searchCriteria.status': 'active',
            'searchCriteria.sourceRefName': 'refs/heads/' + plan.branch,
            'searchCriteria.targetRefName': 'refs/heads/' + plan.baseBranch
        });
        const { data } = await request('GET', repositoryApi(plan) + '/pullrequests?' + query, token);
        if (!Array.isArray(data.value)) throw Error('Azure DevOps returned an unexpected pull-request list.');
        return data.value.find(pr => pr.sourceRefName === 'refs/heads/' + plan.branch &&
            pr.targetRefName === 'refs/heads/' + plan.baseBranch && Number.isInteger(pr.pullRequestId));
    },
    async create(plan, token, title, description, request = azureRequest) {
        const { data } = await request('POST', repositoryApi(plan) + '/pullrequests', token, {
            title, description, isDraft: true, sourceRefName: 'refs/heads/' + plan.branch, targetRefName: 'refs/heads/' + plan.baseBranch
        });
        return data;
    },
    result(pr, plan) {
        if (!Number.isInteger(pr?.pullRequestId) || pr.pullRequestId < 1 ||
            pr.sourceRefName !== 'refs/heads/' + plan.branch || pr.targetRefName !== 'refs/heads/' + plan.baseBranch) {
            throw Error('Azure DevOps did not return a verifiable pull request.');
        }
        return { url: cloneUrl(plan) + '/pullrequest/' + pr.pullRequestId, number: pr.pullRequestId, draft: pr.isDraft === true };
    }
};

module.exports = { organizationName, azureRepository, cloneUrl, azureToken, selectAzureCredentials, azureRequest, repositoryApi, azurePublication };
