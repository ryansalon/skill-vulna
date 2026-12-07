#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const readline = require('node:readline');
const { spawnSync } = require('node:child_process');

const PKG_ROOT = path.resolve(__dirname, '..');
const SKILLS_SRC = path.join(PKG_ROOT, 'skills');
const PKG = JSON.parse(fs.readFileSync(path.join(PKG_ROOT, 'package.json'), 'utf8'));

const USE_COLOR = !process.env.NO_COLOR && process.stdout.isTTY !== false;
const c = (code, text) => (USE_COLOR ? `\x1b[${code}m${text}\x1b[0m` : text);

const BANNER_LINES = [
  '██╗   ██╗██╗   ██╗██╗     ███╗   ██╗ █████╗ ',
  '██║   ██║██║   ██║██║     ████╗  ██║██╔══██╗',
  '██║   ██║██║   ██║██║     ██╔██╗ ██║███████║',
  '╚██╗ ██╔╝██║   ██║██║     ██║╚██╗██║██╔══██║',
  ' ╚████╔╝ ╚██████╔╝███████╗██║ ╚████║██║  ██║',
  '  ╚═══╝   ╚═════╝ ╚══════╝╚═╝  ╚═══╝╚═╝  ╚═╝',
];
const BANNER_GRADIENT = ['38;5;250', '38;5;248', '38;5;245', '38;5;243', '38;5;240', '38;5;238'];

const AVAILABLE_SKILLS = [
  {
    name: 'vulna',
    summary: 'Read-only 4-phase security audit, OWASP Top 10, MySQL & QA review (/vulna)',
  },
  {
    name: 'vulna-fix',
    summary: 'Guided remediation & read-only step-by-step fix playbook (/vulna-fix)',
  },
];

function printBanner() {
  console.log('');
  BANNER_LINES.forEach((line, i) => {
    console.log(c(BANNER_GRADIENT[i], line));
  });
  console.log('');
}

function printHelp() {
  printBanner();
  console.log(`${c('1', 'Usage:')}`);
  console.log('  npx skill-vulna [options]            Install vulna & vulna-fix into your project');
  console.log('  npx skill-vulna -g [options]         Install globally for detected agent runtimes');
  console.log('  npx skill-vulna scan [path]          Run the bundled secret & debug scanner');
  console.log('');
  console.log(`${c('1', 'Options:')}`);
  console.log('  -g, --global                Install into user-global agent skill directories');
  console.log('  -y, --yes                   Skip interactive prompts and install selected skills');
  console.log('  --skill <name|all>          Install specific skill: vulna, vulna-fix, or all');
  console.log('  --agent <target>            Target runtime: auto, agents, agy, claude, opencode, codex, all');
  console.log('  --dir <path>                Override target workspace directory (default: cwd)');
  console.log('  --list                      List bundled skills');
  console.log('  -v, --version               Print version');
  console.log('  -h, --help                  Show this help message');
  console.log('');
}

function parseArgs(argv) {
  const opts = {
    command: 'install',
    global: false,
    yes: false,
    list: false,
    help: false,
    version: false,
    skill: null,
    agent: 'auto',
    dir: process.cwd(),
    scanArgs: [],
  };

  let i = 0;
  if (argv[0] === 'scan') {
    opts.command = 'scan';
    opts.scanArgs = argv.slice(1);
    return opts;
  }

  while (i < argv.length) {
    const arg = argv[i];
    if (arg === '-g' || arg === '--global') {
      opts.global = true;
    } else if (arg === '-y' || arg === '--yes') {
      opts.yes = true;
    } else if (arg === '--list') {
      opts.list = true;
    } else if (arg === '-h' || arg === '--help') {
      opts.help = true;
    } else if (arg === '-v' || arg === '--version') {
      opts.version = true;
    } else if (arg === '--skill' && argv[i + 1]) {
      opts.skill = argv[++i].toLowerCase();
    } else if (arg === '--agent' && argv[i + 1]) {
      opts.agent = argv[++i].toLowerCase();
    } else if (arg === '--dir' && argv[i + 1]) {
      opts.dir = path.resolve(argv[++i]);
    } else if (arg === 'install' || arg === 'add') {
      // Allow `npx skill-vulna install` or `npx skill-vulna add`
    } else {
      console.error(c('31', `Unknown option: ${arg}`));
      process.exit(2);
    }
    i += 1;
  }
  return opts;
}

function resolveTargetRoots(opts) {
  const home = os.homedir();
  const base = opts.dir;

  if (!opts.global) {
    const projectMap = {
      agents: [{ label: 'Universal (.agents/skills)', root: path.join(base, '.agents', 'skills') }],
      agy: [{ label: 'Antigravity (.agents/skills)', root: path.join(base, '.agents', 'skills') }],
      opencode: [{ label: 'OpenCode (.agents/skills)', root: path.join(base, '.agents', 'skills') }],
      codex: [{ label: 'Codex (.agents/skills)', root: path.join(base, '.agents', 'skills') }],
      claude: [{ label: 'Claude Code (.claude/skills)', root: path.join(base, '.claude', 'skills') }],
      all: [
        { label: 'Universal (.agents/skills)', root: path.join(base, '.agents', 'skills') },
        { label: 'Claude Code (.claude/skills)', root: path.join(base, '.claude', 'skills') },
      ],
    };

    if (opts.agent !== 'auto') {
      return projectMap[opts.agent] || projectMap.agents;
    }

    const targets = [{ label: 'Universal (.agents/skills)', root: path.join(base, '.agents', 'skills') }];
    if (fs.existsSync(path.join(base, '.claude'))) {
      targets.push({ label: 'Claude Code (.claude/skills)', root: path.join(base, '.claude', 'skills') });
    }
    return targets;
  }

  const globalCandidates = [
    {
      key: 'agents',
      label: 'Universal (~/.agents/skills)',
      detect: path.join(home, '.agents'),
      root: path.join(home, '.agents', 'skills'),
    },
    {
      key: 'agy',
      label: 'Antigravity (~/.gemini/config/skills)',
      detect: path.join(home, '.gemini', 'config'),
      root: path.join(home, '.gemini', 'config', 'skills'),
    },
    {
      key: 'claude',
      label: 'Claude Code (~/.claude/skills)',
      detect: path.join(home, '.claude'),
      root: path.join(home, '.claude', 'skills'),
    },
    {
      key: 'opencode',
      label: 'OpenCode (~/.config/opencode/skills)',
      detect: path.join(home, '.config', 'opencode'),
      root: path.join(home, '.config', 'opencode', 'skills'),
    },
    {
      key: 'codex',
      label: 'Codex (~/.codex/skills)',
      detect: path.join(home, '.codex'),
      root: path.join(home, '.codex', 'skills'),
    },
  ];

  if (opts.agent === 'all') {
    return globalCandidates.map(({ label, root }) => ({ label, root }));
  }
  if (opts.agent !== 'auto') {
    const match = globalCandidates.find((t) => t.key === opts.agent);
    return match ? [{ label: match.label, root: match.root }] : [{ label: globalCandidates[0].label, root: globalCandidates[0].root }];
  }

  const detected = globalCandidates.filter((t) => fs.existsSync(t.detect));
  if (detected.length === 0) {
    return [{ label: globalCandidates[0].label, root: globalCandidates[0].root }];
  }
  return detected.map(({ label, root }) => ({ label, root }));
}

function ask(question) {
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    rl.question(question, (answer) => {
      rl.close();
      resolve(answer.trim());
    });
  });
}

function runScanner(scanArgs) {
  const scannerPath = path.join(SKILLS_SRC, 'vulna', 'scripts', 'scan_secrets.py');
  const args = [scannerPath, ...(scanArgs.length > 0 ? scanArgs : ['.'])];
  const candidates = process.platform === 'win32' ? ['python', 'python3'] : ['python3', 'python'];

  for (const bin of candidates) {
    const res = spawnSync(bin, args, { stdio: 'inherit' });
    if (!res.error) {
      process.exit(res.status ?? 0);
    }
  }

  console.error(c('31', 'Error: Python 3 is required to run scan_secrets.py but was not found on PATH.'));
  process.exit(1);
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));

  if (opts.version) {
    console.log(PKG.version);
    return;
  }
  if (opts.help) {
    printHelp();
    return;
  }
  if (opts.command === 'scan') {
    runScanner(opts.scanArgs);
    return;
  }

  printBanner();

  if (opts.list) {
    console.log(c('36', 'Bundled skills:'));
    for (const s of AVAILABLE_SKILLS) {
      console.log(`  ${c('1', s.name.padEnd(11))} ${s.summary}`);
    }
    console.log('');
    return;
  }

  console.log(`${c('36', '◆')} Found ${AVAILABLE_SKILLS.length} skills: ${AVAILABLE_SKILLS.map((s) => c('1', s.name)).join(', ')}`);

  let selectedNames;
  if (opts.skill === 'vulna' || opts.skill === 'vulna-fix') {
    selectedNames = [opts.skill];
  } else if (opts.skill === 'all' || opts.yes || !process.stdin.isTTY) {
    selectedNames = AVAILABLE_SKILLS.map((s) => s.name);
  } else {
    console.log('');
    console.log('  1) Both vulna + vulna-fix (recommended)');
    console.log('  2) vulna only (read-only audit)');
    console.log('  3) vulna-fix only (remediation & guide)');
    const choice = await ask(`\n${c('36', '◆')} Select skills to install [1]: `);
    if (choice === '2') {
      selectedNames = ['vulna'];
    } else if (choice === '3') {
      selectedNames = ['vulna-fix'];
    } else {
      selectedNames = ['vulna', 'vulna-fix'];
    }
  }

  const targets = resolveTargetRoots(opts);
  console.log(`${c('36', '◆')} Scope: ${opts.global ? 'Global' : `Project (${opts.dir})`}`);

  for (const target of targets) {
    fs.mkdirSync(target.root, { recursive: true });
    for (const skillName of selectedNames) {
      const src = path.join(SKILLS_SRC, skillName);
      const dest = path.join(target.root, skillName);
      fs.cpSync(src, dest, { recursive: true, force: true });
    }
    console.log(`${c('32', '✓')} Installed ${selectedNames.join(', ')} → ${target.root}`);
  }

  console.log('');
  console.log(`${c('32', 'Done!')} Run ${c('1', '/vulna')} to audit read-only, or ${c('1', '/vulna-fix')} to patch or get a fix guide.`);
  console.log('');
}

main().catch((err) => {
  console.error(c('31', `Install failed: ${err.message}`));
  process.exit(1);
});
