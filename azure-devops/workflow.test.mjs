import assert from 'node:assert/strict';
import test from 'node:test';
import { auditFindings, packageChanges } from './workflow.mjs';

const file = 'Directory.Packages.props';
const header = name => `diff --git a/${name} b/${name}\n--- a/${name}\n+++ b/${name}\n@@ -2 +2 @@\n`;
const original = '  <PackageVersion Include="Example.Dependency" Version="1.1.0" />';
const updated = '  <PackageVersion Include="Example.Dependency" Version="1.2.0" />';
const diff = (before, after, name = file) => header(name) + `-${before}\n+${after}\n`;

test('accepts one version update in an allowlisted dependency manifest', () => {
    assert.deepEqual(packageChanges(diff(original, updated), [file]), [{ file, before: '1.1.0', after: '1.2.0' }]);
});

test('rejects other file, package identity, and the addition of executable build directives', () => {
    assert.throws(() => packageChanges(diff(original, updated, 'Other.csproj'), [file]));
    assert.throws(() => packageChanges(diff(original, updated.replace('Example.Dependency', 'Other.Dependency')), [file]));
    assert.throws(() => packageChanges(diff(original, updated + '\n+  <Target Name="Other" />'), [file]));
});

test('rejects a mode change or two version edits in a single run', () => {
    assert.throws(() => packageChanges(diff(original, updated).replace('---', 'old mode 100644\nnew mode 100755\n---'), [file]));
    const second = 'SomeProject.csproj';
    assert.throws(() => packageChanges(diff(original, updated) + diff(original, updated, second), [file, second]));
});

test('accepts a clean audit without frameworks and blocks incomplete audit reports', () => {
    const clean = {
        version: 1,
        sources: ['https://api.nuget.org/v3/index.json'],
        projects: [{ path: 'Example.csproj' }]
    };
    assert.equal(auditFindings(clean).size, 0);
    assert.throws(() => auditFindings({ ...clean, sources: [] }));
    assert.throws(() => auditFindings({ ...clean, problems: [{ level: 'warning' }] }));
});
