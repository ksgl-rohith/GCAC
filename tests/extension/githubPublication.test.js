'use strict';
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { execFileSync } = require('child_process');
const { GitHubPublication, githubRepository } = require('../../extension/githubPublication');
const { azurePublication, azureRepository } = require('../../extension/azureRepos');
async function run() {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'gcac-publication-'));
    const git = args => execFileSync('git', ['-c', 'core.hooksPath=/dev/null', '-c', 'core.autocrlf=false', ...args], { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
    try {
        assert.deepStrictEqual(githubRepository('git@github.com:owner/repo.git'), { owner: 'owner', repository: 'repo' });
        assert.strictEqual(githubRepository('https://token@github.com/owner/repo.git'), null);
        assert.strictEqual(githubRepository('https://github.com.evil.test/owner/repo'), null);
        git(['init', '-b', 'main']);
        fs.writeFileSync(path.join(root, 'source.cs'), 'unchanged\nold\n');
        git(['add', 'source.cs']);
        git(['-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', 'commit', '-m', 'baseline']);
        const base = git(['rev-parse', 'HEAD']);
        const publisher = new GitHubPublication();
        assert.strictEqual(publisher.prepare({ repositoryPath: root }).status, 'NOT_CONFIGURED');
        git(['remote', 'add', 'origin', 'https://github.com/owner/repo.git']);
        git(['update-ref', 'refs/remotes/origin/main', base]);
        git(['symbolic-ref', 'refs/remotes/origin/HEAD', 'refs/remotes/origin/main']);
        // Windows checkout has CRLF while the publication runner disables
        // system/global Git config and the base commit contains LF.
        const validatedSource = 'unchanged\r\nfixed\r\n';
        fs.writeFileSync(path.join(root, 'source.cs'), validatedSource);
        const patchDiff = git(['-c', 'core.autocrlf=true', 'diff']) + '\n';
        const sha = crypto.createHash('sha256').update(patchDiff).digest('hex');
        const plan = publisher.prepare({ repositoryPath: root, runId: 'run-test', vulnerabilityId: 'VUL-TEST', proposedDiffSha256: sha });
        assert.strictEqual(plan.status, 'READY');
        assert.strictEqual(plan.baseBranch, 'main');
        assert.strictEqual(publisher.prepare({ repositoryPath: root, selectedBase: 'feature/payments' }).baseBranch, 'feature/payments');
        const pushes = [], requests = [];
        let remotePR = null;
        let initialLookup = true;
        let rejectPush = true;
        let tlsFailure = true;
        const service = new GitHubPublication({ getToken: async () => 'fixture-token',
            gitFn: (cwd, args, env) => {
                if (args.includes('push')) {
                    pushes.push({ args, env });
                    if (rejectPush) throw Object.assign(new Error('Git failed'), { stderr: 'remote: Write access to repository not granted. fixture-token' });
                    if (tlsFailure) {
                        tlsFailure = false;
                        throw Object.assign(Error('TLS handshake failed'), { stderr: 'schannel: CRYPT_E_REVOCATION_OFFLINE (0x80092013)' });
                    }
                    return '';
                }
                return git(args);
            }, apiFn: async (method, endpoint, token, body) => {
                requests.push({ method, endpoint, body });
                if (method === 'GET') {
                    if (initialLookup) {
                        initialLookup = false;
                        throw Object.assign(new Error('Truncated response'), { code: 'GITHUB_RESPONSE_UNREADABLE' });
                    }
                    return remotePR ? [remotePR] : [];
                }
                remotePR = { number: 17, html_url: 'https://github.com/owner/repo/pull/17', head: { ref: plan.branch } };
                throw new Error('Response lost after draft creation');
            }
        });
        const input = { plan, worktreeDir: root, approvedFiles: ['source.cs'], patchDiff, runId: 'run-test', expectedHead: base,
            expectedFiles: { 'source.cs': crypto.createHash('sha256').update(validatedSource).digest('hex') }, commitTitle: 'Remediate VUL-TEST', summary: 'Verified fixture' };
        await assert.rejects(service.publish({ ...input, finalApproved: false }), /APPROVAL_MISMATCH/);
        assert.strictEqual(pushes.length, 0);
        await assert.rejects(service.publish({ ...input, finalApproved: true, patchDiff: 'changed' }), /APPROVAL_MISMATCH/);
        await assert.rejects(service.publish({ ...input, finalApproved: true }), error =>
            /GITHUB_PUSH_FAILED: .*could not write/.test(error.message) && !error.message.includes('fixture-token'));
        assert.strictEqual(requests.filter(r => r.method === 'POST').length, 0);
        const firstCommit = git(['rev-parse', 'HEAD']);
        assert.strictEqual(git(['diff', '--numstat', base, firstCommit]), '1\t1\tsource.cs');
        rejectPush = false;
        const result = await service.publish({ ...input, finalApproved: true });
        assert.strictEqual(git(['rev-parse', 'HEAD']), firstCommit, 'Retry should reuse the reviewed local commit');
        assert.strictEqual(requests.filter(r => r.method === 'POST').length, 1);
        assert.strictEqual(result.url, 'https://github.com/owner/repo/pull/17');
        assert.strictEqual(pushes.length, 3);
        assert(pushes[2].args.includes('http.sslBackend=openssl'));
        assert(pushes[2].args.includes('http.sslVerify=true'));
        assert.deepStrictEqual(pushes[2].args.slice(4), pushes[1].args);
        assert.deepStrictEqual(pushes[2].env, pushes[1].env);
        assert(!pushes[0].args.join(' ').includes('fixture-token'));
        assert(pushes[0].env.GIT_CONFIG_VALUE_0.startsWith('AUTHORIZATION: basic '));
        assert.strictEqual(requests.find(request => request.method === 'POST').body.draft, true);
        const repeated = await service.publish({ ...input, finalApproved: true });
        assert.strictEqual(repeated.reused, true);
        assert.strictEqual(pushes.length, 3, 'Repeated publication must reuse the remote PR');
        const azureRemote = 'https://dev.azure.com/example/Payments%20Project/_git/service';
        const azureDestination = { organization: 'example', project: 'Payments Project', repository: 'service' };
        assert.deepStrictEqual(azureRepository(azureRemote), azureDestination);
        assert.deepStrictEqual(azureRepository('git@ssh.dev.azure.com:v3/example/Payments%20Project/service'), azureDestination);
        assert.deepStrictEqual(azureRepository('https://example.visualstudio.com/Payments%20Project/_git/service'), azureDestination);
        assert.strictEqual(azureRepository('https://secret:token@dev.azure.com/example/project/_git/service'), null);
        assert.strictEqual(azureRepository('https://dev.azure.com/example/project/_git/%2e%2e'), null);
        git(['checkout', 'main']);
        git(['remote', 'set-url', 'origin', azureRemote]);
        fs.writeFileSync(path.join(root, 'source.cs'), validatedSource);
        let azurePR;
        const azureRequests = [];
        const request = async (method, endpoint, token, body) => {
            assert.strictEqual(token, 'entra-token');
            azureRequests.push({ method, endpoint, body });
            if (method === 'GET') return { data: { value: azurePR ? [azurePR] : [] } };
            azurePR = { pullRequestId: 24, ...body };
            throw Error('Response lost after draft creation');
        };
        let azurePushes = 0;
        const azureService = new GitHubPublication({
            azure: {
                ...azurePublication, getToken: async () => 'entra-token',
                lookup: (plan, token) => azurePublication.lookup(plan, token, request),
                create: (plan, token, title, description) => azurePublication.create(plan, token, title, description, request)
            },
            getToken: async () => assert.fail('Azure publication must use Entra authentication'),
            gitFn: (cwd, args, env) => {
                if (!args.includes('push')) return git(args);
                azurePushes++;
                assert(args.includes(azureRemote));
                assert(args.includes('HEAD:refs/heads/gcac/vul-test/run-azure'));
                assert(!args.join(' ').includes('entra-token'));
                assert.strictEqual(env.GIT_CONFIG_KEY_0, 'http.' + azureRemote + '.extraheader');
                assert.strictEqual(env.GIT_CONFIG_VALUE_0, 'AUTHORIZATION: Bearer entra-token');
            }
        });
        const azurePlan = azureService.prepare({ repositoryPath: root, runId: 'run-azure',
            vulnerabilityId: 'VUL-TEST', proposedDiffSha256: sha });
        assert.strictEqual(azurePlan.provider, 'azure');
        assert.strictEqual(azurePlan.remote, azureRemote);
        const azureInput = { ...input, runId: 'run-azure', plan: azurePlan, finalApproved: true };
        await assert.rejects(azureService.publish({ ...azureInput, finalApproved: false }), /APPROVAL_MISMATCH/);
        await assert.rejects(azureService.publish({ ...azureInput, plan: { ...azurePlan, project: 'Other' } }), /DESTINATION_INVALID/);
        const azureResult = await azureService.publish(azureInput);
        assert.strictEqual(azureResult.url, azureRemote + '/pullrequest/24');
        assert.strictEqual(azureResult.draft, true);
        const azurePost = azureRequests.find(request => request.method === 'POST');
        assert.strictEqual(azurePost.endpoint, '/example/Payments%20Project/_apis/git/repositories/service/pullrequests');
        assert.strictEqual(azurePost.body.isDraft, true);
        assert.strictEqual(azurePost.body.sourceRefName, 'refs/heads/gcac/vul-test/run-azure');
        assert.strictEqual(azurePost.body.targetRefName, 'refs/heads/main');
        assert.strictEqual((await azureService.publish(azureInput)).reused, true);
        assert.strictEqual(azurePushes, 1);
        console.log('GitHub publication: real local commit, explicit consent/diff binding, scoped branch push, verified draft URL and duplicate reuse tested with mocked remote services.');
        console.log('Azure Repos publication: reviewed destination, Entra authentication, draft PR, and retry tested with mocked remote services.');
    } finally { fs.rmSync(root, { recursive: true, force: true }); }
}
module.exports = { run };
if (require.main === module) run().catch(error => { console.error(error); process.exitCode = 1; });
