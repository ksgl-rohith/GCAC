# GCAC in Azure DevOps Services

The project hub queues verification of one NuGet dependency update against one Azure Repos repository. A reviewer checks the evidence and approves publication. Azure Repos branch policies control merge.

## Set up the pilot

1. In `azure-pipelines.yml`, set the `target` repository resource to the target Azure Repos project and repository. Set its `ref` and `target.json`'s `branch` to the same target branch. In `target.json`, set the solution path and list the dependency manifests eligible for an update. This pilot expects an SDK 10-compatible solution, packages available from nuget.org, and test projects that produce VSTest TRX results.
2. Create an Azure Pipeline pointing at `azure-devops/azure-pipelines.yml`. Set its default branch to your protected GCAC configuration branch. Grant the project Build Service identity read access to the target repository and the work items it processes. Authorize the pipeline to check out the target repository. Keep the Build Service identity read-only on the target repository.
3. Create the `gcac-pr-publication` Azure Pipelines environment and restrict it to this pipeline.
4. Create an Azure Resource Manager service connection named `gcac-pr-publisher` with workload identity federation. Add the service principal to the Azure DevOps organization and grant it repository read, contribute, create branch, and contribute to pull requests on the target repository. Authorize this pipeline alone to use the connection. On the service connection, add a manual approval check with reviewers who can inspect the run evidence and disable self-approval. Add a Branch control check for the protected controller and target refs. Keep permission to bypass branch policies separate from the publisher. Set PR build validation and required review on the target branch.
5. For the private project hub, set `pipelineId` and the pipeline project's `projectId` in `hub/config.json`. Set `publisher` in `hub/vss-extension.json`. From `hub/`, run `npm ci`, `npm run build`, and `npx tfx-cli@0.24.2 extension create --manifest-globs vss-extension.json`. Upload the VSIX to your Marketplace publisher, share it privately with the organization, and install it. Open **Repos → GCAC Remediation** in the pipeline project. Only users with permission to queue the pipeline can submit runs.

Microsoft documentation covers [approvals and checks](https://learn.microsoft.com/en-us/azure/devops/pipelines/process/approvals?view=azure-devops), [service connections](https://learn.microsoft.com/en-us/azure/devops/pipelines/library/connect-to-azure?view=azure-devops), [branch policies](https://learn.microsoft.com/en-us/azure/devops/repos/git/branch-policies?view=azure-devops), and [private extension distribution](https://learn.microsoft.com/en-us/azure/devops/extend/publish/overview?view=azure-devops).

## Run and review

1. Record the finding in an Azure Boards work item in the pipeline project. Attach a Git diff named `gcac.patch` with a single inline version update in an allowlisted `PackageReference` or `PackageVersion` line. Use the ID from the NuGet advisory URL, typically a GHSA identifier.
2. Queue a run from the hub, or use **Run pipeline** and enter the work item ID and advisory ID. Verification looks for the advisory in the baseline dependency graph, applies the patch, checks the resulting dependency graph, and requires passing tests. The test and audit processes run in disposable containers on the verification agent.
3. In the run, inspect the **Tests** tab and the `gcac-evidence` artifact. It contains the patch, the before and after audit reports, and a manifest binding the patch hash to the base commit, work item revision, and run ID. Approve the publication stage when the evidence is satisfactory.
4. Open the PR linked to the work item. Reviewers use the repository's regular merge checks. If the target branch has moved before publication, queue a new verification against the latest revision.

This branch implements attachment-based intake and verification of human-authored NuGet patches. CSV/Excel intake, AI patch generation, other scanners and languages, and organization-wide findings history are outside this pilot.
