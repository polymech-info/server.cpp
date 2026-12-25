import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const pkg = dirname(here);

const version = spawnSync(process.execPath, [join(here, 'test-version.mjs')], { stdio: 'inherit' });
if ((version.status ?? 1) !== 0)
  process.exit(version.status ?? 1);

const policyExe = join(pkg, 'build', 'dev', process.platform === 'win32' ? 'pm-server-policy-test.exe' : 'pm-server-policy-test');
if (!existsSync(policyExe)) {
  console.error('pm-server-policy-test is not built. From packages/server.cpp: npm run build:cpp');
  process.exit(1);
}
const policy = spawnSync(policyExe, [], { stdio: 'inherit', cwd: pkg });
process.exit(policy.status ?? 1);
