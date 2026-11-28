'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const cp = require('node:child_process');
const project = path.resolve(__dirname, '../..');
const out = fs.mkdtempSync(path.join(os.tmpdir(), 'median-bounded-reader-'));
const args = process.argv.slice(2), option = (name, fallback) =>
  args.includes(name) ? args[args.indexOf(name) + 1] : fallback;
const jdk = option('--jdk', process.env.JAVA_HOME || '');
function run(name, arguments_) {
  const executable = jdk ? path.join(jdk, 'bin', name + (process.platform === 'win32' ? '.exe' : '')) : name;
  const result = cp.spawnSync(executable, arguments_,
    { encoding: 'utf8', maxBuffer: 4 * 1024 * 1024 });
  if (result.status !== 0) throw result.error || new Error(result.stderr || result.stdout);
  process.stdout.write(result.stdout);
}
try {
  run('javac', ['-encoding', 'UTF-8', '--release', '8', '-d', out,
    path.join(project, 'app/src/main/java/com/xinyv/median/BoundedFileReader.java'),
    path.join(__dirname, 'BoundedFileReaderSelfTest.java')]);
  run('java', ['-Xmx192m', '-cp', out, 'com.xinyv.median.BoundedFileReaderSelfTest']);
} finally {
  fs.rmSync(out, { recursive: true, force: true });
}
