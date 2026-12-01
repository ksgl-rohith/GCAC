'use strict';
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const path = require('node:path');
const fs = require('node:fs');
const os = require('node:os');
const { ScannerAdapter } = require('../scannerAdapter');
const { NormalizedFinding, SCANNER_STATUS } = require('../findingModel');
const { findExecutableOnPath } = require('../../sandbox/environmentDiscovery');

class TrivyScanner extends ScannerAdapter {
    constructor(installDirectory) {
        super({ id: 'trivy', name: 'Trivy dependency vulnerabilities',
            supportedLanguages: ['dotnet', 'java', 'python', 'javascript', 'go', 'ruby', 'rust'],
            supportedCategories: ['Dependency advisory'] });
        this.optIn = true;
        this.installDirectory = installDirectory;
    }

    async isAvailable() {
        const binary = process.platform === 'win32' ? 'trivy.exe' : 'trivy';
        const managed = this.installDirectory && path.join(this.installDirectory, binary);
        const binaryPath = managed && fs.existsSync(managed) ? managed : findExecutableOnPath([binary]);
        return { available: Boolean(binaryPath), binaryPath, reason: binaryPath ? '' : 'Select Install Trivy in the Scans view.' };
    }

    async scan(workspace, target, options = {}) {
        const start = Date.now();
        const result = { scannerId: this.id, findings: [], errors: [], warnings: [], coverage: 'Trivy filesystem dependency advisories' };
        try {
            const availability = await this.isAvailable();
            if (!availability.available) {
                result.status = SCANNER_STATUS.NOT_INSTALLED;
                result.warnings.push(availability.reason);
                return result;
            }
            options.abortSignal?.throwIfAborted();
            const scanTarget = path.resolve(target || workspace);
            const scanDirectory = fs.statSync(scanTarget).isDirectory() ? scanTarget : path.dirname(scanTarget);
            const { stdout } = await promisify(execFile)(availability.binaryPath, [
                'fs', '--scanners', 'vuln', '--format', 'json', '--no-progress',
                '--skip-dirs', '.git', '--skip-dirs', 'node_modules', '--', scanTarget
            ], { cwd: os.tmpdir(), timeout: options.timeoutMs || 300000, signal: options.abortSignal, maxBuffer: 32 * 1024 * 1024, windowsHide: true });
            const report = JSON.parse(stdout);
            if (!Number.isInteger(report.SchemaVersion)) throw Error('Invalid Trivy report.');
            const root = options.repoContext?.repositoryRoot || scanDirectory;
            for (const group of report.Results || []) {
                for (const advisory of group.Vulnerabilities || []) {
                    if (!advisory.VulnerabilityID) continue;
                    const filePath = [advisory.PkgPath, group.Target].filter(Boolean).map(location => {
                        try {
                            const file = fs.realpathSync(path.resolve(scanDirectory, location));
                            const relative = path.relative(root, file).replace(/\\/g, '/');
                            return relative && !relative.startsWith('../') && relative !== '..' && !path.isAbsolute(relative) && fs.statSync(file).isFile()
                                ? relative : null;
                        } catch { return null; }
                    }).find(Boolean);
                    if (!filePath) {
                        result.warnings.push('Could not map ' + advisory.VulnerabilityID + ' to a repository file.');
                        continue;
                    }
                    result.findings.push(new NormalizedFinding({
                        ...options.repoContext, scannerId: this.id, scanId: options.scanId,
                        filePath, ruleId: advisory.VulnerabilityID, title: advisory.Title || advisory.VulnerabilityID,
                        cwe: advisory.CweIDs?.[0], severity: advisory.Severity,
                        evidence: advisory.PkgName + '@' + advisory.InstalledVersion,
                        packageName: advisory.PkgName, currentVersion: advisory.InstalledVersion,
                        fixedVersion: advisory.FixedVersion, advisoryUrl: advisory.PrimaryURL,
                        sourceClassification: 'ExternalAdvisory', detectionMethod: 'TRIVY_PACKAGE_VERSION'
                    }));
                }
            }
            result.status = result.warnings.length ? SCANNER_STATUS.PARTIAL : report.Results?.length ? SCANNER_STATUS.COMPLETED : SCANNER_STATUS.NO_SCANNABLE_INPUTS;
        } catch (error) {
            result.status = options.abortSignal?.aborted ? SCANNER_STATUS.CANCELLED : SCANNER_STATUS.FAILED;
            const { redactCredentials } = require('../../credentialRedaction');
            const diagnostic = redactCredentials(String(error.stderr || error.message || '').trim()).slice(-1400);
            const diskFull = /no space left|not enough space on the disk|ENOSPC/i.test(diagnostic);
            const hint = diskFull ? ' Free space on the temporary and Trivy cache drives, then scan again.' : '';
            result.errors.push('Trivy scan failed' + (error.code ? ' (' + error.code + ')' : '') + '. ' + diagnostic + hint);
        } finally {
            result.durationMs = Date.now() - start;
        }
        return result;
    }
}
module.exports = { TrivyScanner };
