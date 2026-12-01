import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { azureRepository } = require('../extension/azureRepos.js');
const sha256 = data => createHash('sha256').update(data).digest('hex');
const guid = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i;
const advisoryId = /^(?:CVE-\d{4}-\d{4,}|GHSA-[\da-z]{4}-[\da-z]{4}-[\da-z]{4})$/i;
const checkoutPath = value => typeof value === 'string' &&
    /^[\w.-]+(?:\/[\w.-]+)*$/.test(value) && !value.split('/').some(part => ['.', '..', '.git'].includes(part));

function run(command, args, options = {}) {
    try {
        return execFileSync(command, args, {
            encoding: 'utf8', maxBuffer: 16 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'], ...options
        });
    } catch (error) {
        // Build tools can emit Azure Pipelines logging commands. Keep their raw output off the agent console.
        throw new Error(`${command} ${args[0]} failed (exit ${error.status ?? 'unknown'}).`);
    }
}

function config() {
    const value = JSON.parse(readFileSync(new URL('./target.json', import.meta.url), 'utf8'));
    if (!/^refs\/heads\/[\w./-]+$/.test(value.branch) || !checkoutPath(value.solution) ||
        !Array.isArray(value.packageFiles) || !value.packageFiles.length ||
        value.packageFiles.some(file => !checkoutPath(file) || !/\.(?:csproj|props)$/.test(file))) {
        throw new Error('Check azure-devops/target.json.');
    }
    return value;
}

function workItemId(value) {
    if (!/^[1-9]\d{0,9}$/.test(String(value)) || Number(value) > 2147483647) {
        throw new Error('Enter a valid Azure Boards work item ID.');
    }
    return Number(value);
}

export function packageChanges(diff, packageFiles) {
    const packageLine = /^(\s*<Package(?:Reference|Version) Include="[\w.-]+" Version=")(\d[\w.+-]*)("\s*\/>\s*)$/;
    const changes = [];
    for (const file of diff.split(/^diff --git /m).slice(1)) {
        const namedFile = file.match(/^a\/([\w./-]+) b\/\1\r?$/m)?.[1];
        if (!packageFiles.includes(namedFile) || /^(?:old mode|new mode|new file mode|deleted file mode|similarity index) /m.test(file)) {
            throw new Error('The patch must update existing, allowlisted dependency manifests.');
        }
        const hunks = file.split(/^@@ .+? @@.*$/m).slice(1);
        if (!hunks.length) throw new Error('Expected an inline package version update.');
        for (const hunk of hunks) {
            const lines = hunk.split(/\r?\n/).slice(1);
            const removed = lines.filter(line => line.startsWith('-'));
            const added = lines.filter(line => line.startsWith('+'));
            if (removed.length !== added.length || !removed.length ||
                lines.some(line => line && !line.startsWith('-') && !line.startsWith('+'))) {
                throw new Error('Each changed line must replace a package version.');
            }
            for (let i = 0; i < removed.length; i++) {
                const before = packageLine.exec(removed[i].slice(1));
                const after = packageLine.exec(added[i].slice(1));
                if (!before || !after || before[1] !== after[1] || before[3].trim() !== after[3].trim() || before[2] === after[2]) {
                    throw new Error('Only inline package versions may change.');
                }
                changes.push({ file: namedFile, before: before[2], after: after[2] });
            }
        }
    }
    if (changes.length !== 1) throw new Error('Submit exactly one dependency version change per run.');
    return changes;
}

function requestFactory(organization) {
    const token = process.env.AZDO_TOKEN;
    if (!token) throw new Error('Azure DevOps authentication is unavailable.');
    return async function request(project, api, query = {}, body) {
        const url = new URL(`https://dev.azure.com/${organization}/${encodeURIComponent(project)}/_apis/${api}`);
        url.search = new URLSearchParams({ 'api-version': '7.1', ...query }).toString();
        const response = await fetch(url, {
            method: body ? 'POST' : 'GET', redirect: 'error', signal: AbortSignal.timeout(45000),
            headers: { Authorization: `Bearer ${token}`, ...(body ? { 'Content-Type': 'application/json' } : {}) },
            body: body && JSON.stringify(body)
        });
        if (!response.ok) throw new Error(`Azure DevOps request failed (HTTP ${response.status}).`);
        return response;
    };
}

async function prepare(ctx, request) {
    const id = workItemId(process.env.GCAC_WORK_ITEM);
    const advisory = (process.env.GCAC_ADVISORY ?? '').toUpperCase();
    if (!advisoryId.test(advisory)) throw new Error('Enter a CVE or GHSA advisory ID.');
    const project = process.env.SYSTEM_TEAMPROJECTID;
    if (!guid.test(project ?? '')) throw new Error('Azure Boards project ID is unavailable.');
    const item = await (await request(project, `wit/workitems/${id}`, { $expand: 'relations' })).json();
    if (item.fields?.['System.TeamProject'] !== process.env.SYSTEM_TEAMPROJECT) {
        throw new Error('The work item must belong to this project.');
    }
    const attachment = (item.relations ?? []).filter(rel => rel.rel === 'AttachedFile' && rel.attributes?.name === 'gcac.patch');
    if (attachment.length !== 1) throw new Error('Attach a single file named gcac.patch to the work item.');
    const attachmentId = new URL(attachment[0].url).pathname.split('/').at(-1);
    if (!guid.test(attachmentId)) throw new Error('Invalid patch attachment ID.');
    const download = await request(project, `wit/attachments/${attachmentId}`);
    const chunks = [];
    let size = 0;
    for await (const chunk of download.body) {
        size += chunk.length;
        if (size > 256 * 1024) throw new Error('The patch exceeds 256 KiB.');
        chunks.push(chunk);
    }
    const patch = Buffer.concat(chunks);
    mkdirSync(ctx.input, { recursive: true });
    writeFileSync(join(ctx.input, 'proposed.patch'), patch);
    writeFileSync(join(ctx.input, 'intake.json'), JSON.stringify({ id, advisory, revision: item.rev }));
}

function audit(ctx, label) {
    const raw = ctx.dotnet('package', 'list', '--project', ctx.settings.solution,
        '--source', 'https://api.nuget.org/v3/index.json', '--vulnerable', '--include-transitive',
        '--no-restore', '--format', 'json', '--output-version', '1');
    const report = JSON.parse(raw);
    writeFileSync(join(ctx.evidence, `audit-${label}.json`), JSON.stringify(report, null, 2));
    return auditFindings(report);
}

export function auditFindings(report) {
    // NuGet may omit frameworks for a project with no vulnerable packages.
    if (report.version !== 1 || report.problems?.length ||
        !report.sources?.includes('https://api.nuget.org/v3/index.json') ||
        !Array.isArray(report.projects) || !report.projects.length ||
        report.projects.some(project => !project.path || (project.frameworks && !Array.isArray(project.frameworks)))) {
        throw new Error('Expected a complete NuGet package audit from nuget.org.');
    }
    return new Set(report.projects.flatMap(project => (project.frameworks ?? []).flatMap(framework =>
        [...(framework.topLevelPackages ?? []), ...(framework.transitivePackages ?? [])]
            .flatMap(pkg => (pkg.vulnerabilities ?? []).map(vuln =>
                `${project.path} ${framework.framework} ${pkg.id.toLowerCase()} ${new URL(vuln.advisoryurl).href.toUpperCase()}`)))));
}

function verify(ctx) {
    const intake = JSON.parse(readFileSync(join(ctx.input, 'intake.json')));
    const base = ctx.git('rev-parse', 'HEAD').trim();
    const restore = () => ctx.dotnet('restore', ctx.settings.solution, '--source', 'https://api.nuget.org/v3/index.json',
        '-p:NuGetAudit=true', '-p:NuGetAuditMode=all', '-p:WarningsAsErrors=NU1900%3BNU1905');
    ctx.git('apply', '--index', join(ctx.input, 'proposed.patch'));
    const patch = ctx.git('diff', '--cached', '--binary', '--no-ext-diff', '--no-color', '--');
    const changes = packageChanges(ctx.git('diff', '--cached', '--unified=0', '--no-ext-diff', '--no-color', '--'), ctx.settings.packageFiles);
    ctx.git('restore', '--staged', '--worktree', '--', changes[0].file);

    mkdirSync(ctx.evidence, { recursive: true });
    restore();
    const baseline = audit(ctx, 'before');
    const matches = value => value.replace(/\/$/, '').split('/').at(-1) === intake.advisory;
    if (![...baseline].some(matches)) throw new Error('The baseline scan did not report the specified advisory.');

    const patchFile = join(ctx.evidence, 'approved.patch');
    writeFileSync(patchFile, patch);
    ctx.git('apply', '--index', patchFile);
    restore();
    const after = audit(ctx, 'after');
    if ([...after].some(matches) || [...after].some(value => !baseline.has(value))) {
        throw new Error('The advisory remains or the patch introduced a new vulnerable dependency.');
    }
    ctx.dotnet('test', ctx.settings.solution, '--no-restore', '--logger', 'trx', '--results-directory', '/results');
    const tests = readdirSync(ctx.results).filter(name => name.endsWith('.trx'));
    const executed = tests.some(name => /<Counters\s[^>]*\bexecuted="[1-9]\d*"/.test(readFileSync(join(ctx.results, name), 'utf8')));
    if (!executed) throw new Error('Verification requires a test run with at least one executed test.');
    const manifest = { ...intake, base, branch: ctx.settings.branch, repository: ctx.origin, runId: ctx.runId,
        patchSha256: sha256(readFileSync(patchFile)), changes, tests };
    writeFileSync(join(ctx.evidence, 'review.json'), JSON.stringify(manifest, null, 2) + '\n');
    console.log('Verification passed. Review approved.patch, review.json, both audit reports, and the Tests tab before approval.');
}

async function publish(ctx, request) {
    const manifest = JSON.parse(readFileSync(join(ctx.artifact, 'review.json')));
    const patch = join(ctx.artifact, 'approved.patch');
    if (manifest.runId !== ctx.runId || manifest.repository !== ctx.origin || manifest.branch !== ctx.settings.branch ||
        manifest.patchSha256 !== sha256(readFileSync(patch)) || !advisoryId.test(manifest.advisory)) {
        throw new Error('The approved evidence does not match this run.');
    }
    const id = workItemId(manifest.id);
    const authenticatedGit = (...args) => ctx.gitWithEnv({
        GIT_CONFIG_COUNT: '1', GIT_CONFIG_KEY_0: 'http.extraHeader',
        GIT_CONFIG_VALUE_0: `AUTHORIZATION: Bearer ${process.env.AZDO_TOKEN}`, GIT_TERMINAL_PROMPT: '0'
    }, ...args);
    const latest = authenticatedGit('ls-remote', '--exit-code', 'origin', manifest.branch).split('\t')[0];
    if (latest !== manifest.base || ctx.git('rev-parse', 'HEAD').trim() !== manifest.base) {
        throw new Error('The target branch has moved. Queue a new run to verify the patch against the current revision.');
    }
    ctx.git('apply', '--index', patch);
    packageChanges(ctx.git('diff', '--cached', '--unified=0', '--no-ext-diff', '--no-color', '--'), ctx.settings.packageFiles);
    const source = `refs/heads/gcac/work-item-${id}/run-${ctx.runId}`;
    const timestamp = ctx.git('show', '-s', '--format=%cI', 'HEAD').trim();
    ctx.gitWithEnv({ GIT_AUTHOR_DATE: timestamp, GIT_COMMITTER_DATE: timestamp },
        '-c', 'user.name=GCAC', '-c', 'user.email=gcac-automation@local.invalid',
        'commit', '-m', `Update dependency for Azure Boards #${id}`);
    const commit = ctx.git('rev-parse', 'HEAD').trim();
    const existing = authenticatedGit('ls-remote', 'origin', source).split('\t')[0];
    if (existing && existing !== commit) throw new Error('The publication branch contains a different commit.');
    if (!existing) authenticatedGit('push', `--force-with-lease=${source}:`, 'origin', `${commit}:${source}`);

    const project = ctx.repository.project;
    const prs = `git/repositories/${encodeURIComponent(ctx.repository.repository)}/pullrequests`;
    const result = await (await request(project, prs, {
        'searchCriteria.sourceRefName': source, 'searchCriteria.targetRefName': manifest.branch, 'searchCriteria.status': 'all'
    })).json();
    if (!Array.isArray(result.value)) throw new Error('Azure Repos returned an invalid pull request list.');
    const pr = result.value[0] ?? await (await request(project, prs, {}, {
        sourceRefName: source, targetRefName: manifest.branch,
        title: `GCAC dependency update for work item #${id}`,
        description: `Verified ${manifest.advisory} in pipeline run ${ctx.runId}. See gcac-evidence for the reviewed diff and rescans.`,
        workItemRefs: [{ id: String(id) }]
    })).json();
    if (!Number.isInteger(pr.pullRequestId)) throw new Error('Azure Repos did not return a pull request ID.');
    console.log(`Azure Repos pull request #${pr.pullRequestId}.`);
}

async function main() {
    const root = resolve(process.env.PIPELINE_WORKSPACE);
    const target = join(root, 's', 'target');
    const gitWithEnv = (env, ...args) => run('git', args, { cwd: target, env: { ...process.env, ...env } });
    const git = (...args) => gitWithEnv({}, ...args);
    const origin = git('remote', 'get-url', 'origin').trim();
    const repository = azureRepository(origin);
    const runId = workItemId(process.env.BUILD_BUILDID);
    if (!repository) throw new Error('The pipeline checkout must be an Azure Repos repository.');
    const ctx = { git, gitWithEnv, origin, repository, runId, settings: config(),
        input: join(root, 'gcac-input'), evidence: join(root, 'gcac-evidence'), artifact: join(root, 'gcac-evidence'),
        results: join(root, 'gcac-results') };
    switch (process.argv[2]) {
        case 'prepare': return prepare(ctx, requestFactory(repository.organization));
        case 'publish': return publish(ctx, requestFactory(repository.organization));
        case 'verify':
            if (process.env.AZDO_TOKEN || !existsSync(join(target, ctx.settings.solution))) {
                throw new Error('Check verification credentials and the configured solution path.');
            }
            const packages = join(root, 'gcac-packages');
            for (const directory of [ctx.results, packages]) mkdirSync(directory, { recursive: true });
            ctx.dotnet = (...args) => run('docker', ['run', '--rm', '--cap-drop=ALL', '--security-opt=no-new-privileges',
                ...(args[0] === 'test' ? ['--network', 'none'] : []),
                '--user', `${process.getuid()}:${process.getgid()}`,
                '-e', 'DOTNET_CLI_HOME=/tmp', '-e', 'DOTNET_NOLOGO=1', '-e', 'NUGET_PACKAGES=/packages',
                '--mount', `type=bind,source=${target},target=/target`,
                '--mount', `type=bind,source=${join(target, '.git')},target=/target/.git,readonly`,
                '--mount', `type=bind,source=${packages},target=/packages`,
                '--mount', `type=bind,source=${ctx.results},target=/results`,
                '-w', '/target', 'mcr.microsoft.com/dotnet/sdk:10.0', 'dotnet', ...args]);
            return verify(ctx);
        default: throw new Error('Expected prepare, verify, or publish.');
    }
}

if (process.argv[1] && resolve(process.argv[1]) === resolve(require('node:url').fileURLToPath(import.meta.url))) {
    main().catch(error => { console.error(error.message.replace(/[\r\n]+/g, ' ')); process.exitCode = 1; });
}
