'use strict';
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { pipeline } = require('node:stream/promises');
const { promisify } = require('node:util');
const run = promisify(require('node:child_process').execFile);

async function installTrivy(directory) {
    const platformAsset = {
        'win32-x64': 'windows-64bit.zip',
        'linux-x64': 'Linux-64bit.tar.gz',
        'linux-arm64': 'Linux-ARM64.tar.gz',
        'darwin-x64': 'macOS-64bit.tar.gz',
        'darwin-arm64': 'macOS-ARM64.tar.gz'
    }[process.platform + '-' + process.arch];
    if (!platformAsset) throw Error('Automatic installation is unavailable for this platform. Install Trivy on PATH.');
    if (!directory) throw Error('Extension storage is unavailable.');
    const releaseRoot = 'https://github.com/aquasecurity/trivy/releases/download/';
    const releases = 'https://github.com/aquasecurity/trivy/releases/';
    const latest = await fetch(releases + 'latest', {
        method: 'HEAD', redirect: 'manual', signal: AbortSignal.timeout(30000)
    });
    const location = latest.headers.get('location');
    if (latest.status < 300 || latest.status >= 400 || !location) {
        throw Error('Cannot reach the Trivy release page (HTTP ' + latest.status + '). Check access to github.com.');
    }
    const tagUrl = new URL(location, releases);
    const tag = tagUrl.pathname.split('/').pop();
    if (!/^v\d+\.\d+\.\d+$/.test(tag) || tagUrl.href !== releases + 'tag/' + tag) throw Error('Unexpected Trivy release redirect.');
    const prefix = 'trivy_' + tag.slice(1);
    const name = prefix + '_' + platformAsset;
    const manifest = await fetch(releaseRoot + tag + '/' + prefix + '_checksums.txt', { signal: AbortSignal.timeout(30000) });
    if (!manifest.ok) throw Error('Trivy checksum download failed (HTTP ' + manifest.status + ').');
    const matches = (await manifest.text()).split(/\r?\n/).map(line => /^([a-f0-9]{64})\s+\*?(\S+)$/.exec(line.trim()))
        .filter(entry => entry && entry[2] === name);
    if (matches.length !== 1) throw Error('The release checksum manifest has no unique entry for ' + name + '.');
    const expectedHash = matches[0][1];
    await fs.promises.mkdir(directory, { recursive: true });
    const stage = await fs.promises.mkdtemp(path.join(directory, 'install-'));
    const binary = process.platform === 'win32' ? 'trivy.exe' : 'trivy';
    try {
        const response = await fetch(releaseRoot + tag + '/' + name, { signal: AbortSignal.timeout(300000) });
        if (!response.ok) throw Error('Trivy download failed (HTTP ' + response.status + ').');
        const archive = path.join(stage, name);
        await pipeline(response.body, fs.createWriteStream(archive, { flags: 'wx' }));
        const hash = crypto.createHash('sha256');
        for await (const chunk of fs.createReadStream(archive)) hash.update(chunk);
        if (hash.digest('hex') !== expectedHash) throw Error('Trivy archive checksum mismatch.');
        const tar = process.platform === 'win32' ? path.join(process.env.SystemRoot, 'System32', 'tar.exe') : '/usr/bin/tar';
        await run(tar, ['-xf', archive, binary], { cwd: stage, windowsHide: true, timeout: 120000 });
        const executable = path.join(stage, binary);
        if (!(await fs.promises.lstat(executable)).isFile()) throw Error('Invalid Trivy executable.');
        await fs.promises.chmod(executable, 0o755);
        await run(executable, ['--version'], { cwd: stage, windowsHide: true, timeout: 30000 });
        await fs.promises.rename(executable, path.join(directory, binary));
        return tag;
    } finally {
        await fs.promises.rm(stage, { recursive: true, force: true });
    }
}

module.exports = { installTrivy };
