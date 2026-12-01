import * as SDK from 'azure-devops-extension-sdk';
import { CommonServiceIds, getClient } from 'azure-devops-extension-api';
import { PipelinesRestClient } from 'azure-devops-extension-api/Pipelines';
import { WorkItemTrackingRestClient } from 'azure-devops-extension-api/WorkItemTracking';

const byId = id => document.getElementById(id);
const status = byId('status');
const queue = byId('queue');
const workItemLink = byId('work-item-link');
const runLink = byId('run-link');

function link(element, url) {
    element.href = url;
    element.hidden = false;
}

async function load() {
    await SDK.init({ loaded: false, applyTheme: true });
    await SDK.ready();
    const service = await SDK.getService(CommonServiceIds.ProjectPageService);
    const project = await service.getProject();
    const response = await fetch('./config.json');
    if (!response.ok) throw new Error('The hub configuration could not be loaded.');
    const { pipelineId, projectId } = await response.json();
    const organization = SDK.getHost().name;
    if (!project?.id || !/^[a-z0-9-]+$/i.test(organization) || !Number.isSafeInteger(pipelineId) || pipelineId < 1) {
        throw new Error('Configure the GCAC pipeline ID before installing the hub.');
    }
    if (project.id.toLowerCase() !== projectId?.toLowerCase()) {
        throw new Error('Open GCAC Remediation in the project configured for this extension.');
    }

    const base = `https://dev.azure.com/${organization}/${encodeURIComponent(project.name)}`;
    const pipelines = getClient(PipelinesRestClient);
    const workItems = getClient(WorkItemTrackingRestClient);
    link(byId('history-link'), `${base}/_build?definitionId=${pipelineId}`);
    queue.disabled = false;
    byId('finding').addEventListener('submit', async event => {
        event.preventDefault();
        const id = Number(byId('work-item').value);
        const advisory = byId('advisory').value.trim().toUpperCase();
        if (!Number.isInteger(id) || id < 1 || id > 2147483647 ||
            !/^(?:CVE-\d{4}-\d{4,}|GHSA-[\da-z]{4}-[\da-z]{4}-[\da-z]{4})$/i.test(advisory)) {
            status.textContent = 'Enter a valid work item ID and NuGet advisory ID.';
            return;
        }

        queue.disabled = true;
        runLink.hidden = true;
        workItemLink.hidden = true;
        status.textContent = 'Checking the work item…';
        try {
            const item = await workItems.getWorkItem(id, project.id, ['System.TeamProject']);
            if (item.fields?.['System.TeamProject'] !== project.name) throw new Error('The work item belongs to another project.');
            link(workItemLink, `${base}/_workitems/edit/${id}`);
            const run = await pipelines.runPipeline({ templateParameters: { workItem: id, advisory } }, project.id, pipelineId);
            if (!Number.isSafeInteger(run.id)) throw new Error('The run ID was unavailable.');
            link(runLink, `${base}/_build/results?buildId=${run.id}`);
            status.textContent = `Verification queued as run ${run.id}.`;
        } catch {
            status.textContent = 'The request did not return a run ID. Check pipeline history before retrying.';
        } finally {
            queue.disabled = false;
        }
    });
    await SDK.notifyLoadSucceeded();
}

load().catch(error => {
    status.textContent = error.message;
    SDK.notifyLoadSucceeded();
});
