'use strict';
const { selectAzureCredentials, organizationName, azureRepository, cloneUrl, azureRequest, repositoryApi, azurePublication } = require('./azureRepos');
const { cloneSelectedRepository } = require('./githubRepositoryPicker');

async function list(resource, token, params = {}) {
    const values = [];
    const query = new URLSearchParams(params);
    const seen = new Set();
    for (;;) {
        const { data, continuation } = await azureRequest('GET', resource + '?' + query, token);
        if (!Array.isArray(data.value)) throw Error('Azure DevOps returned an unexpected list response.');
        values.push(...data.value);
        if (!continuation) return values;
        if (seen.has(continuation)) throw Error('Azure DevOps repeated a pagination token.');
        seen.add(continuation);
        query.set('continuationToken', continuation);
    }
}

async function cloneAzureRepository(vscode) {
    const organization = (await vscode.window.showInputBox({
        title: 'Azure DevOps organization',
        prompt: 'Enter the organization name from dev.azure.com/<organization>',
        validateInput: name => organizationName.test(name.trim()) ? undefined : 'Enter a valid Azure DevOps organization name.'
    }))?.trim();
    if (!organization) return;
    const progress = (title, task) => vscode.window.withProgress({ location: vscode.ProgressLocation.Notification, title }, task);
    const token = await selectAzureCredentials(vscode, organization, 'Read');
    if (!token) return;
    const repositories = await progress('Loading Azure Repos repositories', () =>
        list('/' + organization + '/_apis/git/repositories', token));
    const candidates = [];
    for (const item of repositories) {
        const destination = azureRepository(item.remoteUrl);
        if (!destination || destination.organization.toLowerCase() !== organization.toLowerCase() || item.isDisabled || item.isInMaintenance) continue;
        candidates.push({
            label: destination.repository, description: destination.project, destination,
            defaultBranch: item.defaultBranch?.replace(/^refs\/heads\//, '')
        });
    }
    if (!candidates.length) throw Error('No Azure Repos Git repositories are available in this organization.');
    const repo = await vscode.window.showQuickPick(candidates, { title: 'Choose an Azure Repos repository to clone', matchOnDescription: true });
    if (!repo) return;
    const refs = await progress('Loading Azure Repos branches', () =>
        list(repositoryApi(repo.destination) + '/refs', token, { filter: 'heads/', $top: '1000' }));
    const branches = refs.filter(ref => ref.name?.startsWith('refs/heads/')).map(ref => {
        const label = ref.name.slice('refs/heads/'.length);
        return { label, description: label === repo.defaultBranch ? 'Default' : '' };
    });
    const url = cloneUrl(repo.destination);
    return cloneSelectedRepository(vscode, {
        repo, branches, name: repo.label, url, authScope: url, authHeader: azurePublication.gitHeader(token)
    });
}

module.exports = { cloneAzureRepository };
