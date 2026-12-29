import { describe, it, expect } from 'vitest';
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import ts from 'typescript';

// Reads the sources for calls that need care each time they are used, and fails on one in a place
// that is not listed. A new place is added to its list with the reason.

const CHECKS_OWN_API = 'a developer\'s check: sends API_KEY to the heretix-api it is pointed at';
const MIGRATION = 'a one-off migration: the statement is written in the code, its values are parameters';

/** What a file may use, and why. A name that ends in * stands for every file that starts like it. */
const ALLOWED: Record<string, Record<string, string>> = {
  'starting programs': {
    'jobs/runner.ts': 'runs each import in a process of its own, without the keys clients call this API with',
    'worker/ubuntu-tracker-fetcher.ts': 'git, with fixed arguments and without this API\'s secrets',
    'scripts/migrate-all.ts': 'runs the migration scripts next to it',
  },
  'unsafe SQL': {
    'test-utils/db.ts': 'empties the test database, a fixed statement',
    'scripts/migrate-*': MIGRATION,
  },
  'Prisma.raw': {
    'api/routes/vulnerabilities.ts': 'a column name written in the code',
  },
  'running text as code': {},
  // Next to a secret, a plain request is one mistake away from sending it: axios and fetch follow
  // redirects, and axios' errors hold the whole request (see utils/secret-request.ts).
  'a plain request next to a secret': {
    'utils/secret-request.ts': 'the one place requests with a secret leave from',
    'worker/cisco-fetcher.ts': 'the CSAF files are public; the token goes through secretRequest',
    'worker/zabbix-fetcher.ts': 'the search-only key zabbix.com gives every visitor\'s browser',
    'scripts/validate-*': CHECKS_OWN_API,
    'scripts/lib/osv-distro-sweep.ts': CHECKS_OWN_API,
  },
};

const SRC = path.resolve(import.meta.dirname, '..');
const PROGRAM_MODULES = /^(node:)?(child_process|cluster|worker_threads)$/;
const EVAL_MODULES = /^(node:)?vm$/;
const SECRET = /authorization|api[-_]?key|secret|password|bearer|access_?token/i;

/** The risky things `text` does, by the names of ALLOWED. Comments do not count. */
function riskyUses(text: string): string[] {
  const source = ts.createSourceFile('x.ts', text, ts.ScriptTarget.Latest, true);
  const found = new Set<string>();
  let secret = false;
  let request = false;
  const fromModule = (name: string) => {
    if (PROGRAM_MODULES.test(name)) found.add('starting programs');
    if (EVAL_MODULES.test(name)) found.add('running text as code');
  };
  const visit = (node: ts.Node) => {
    if (ts.isImportDeclaration(node)) {
      if (!node.importClause?.isTypeOnly) fromModule((node.moduleSpecifier as ts.StringLiteral).text);
      return; // `import { secretRequest }` is no secret
    }
    if (ts.isCallExpression(node)) {
      const [arg] = node.arguments;
      const callee = node.expression.getText();
      if ((node.expression.kind === ts.SyntaxKind.ImportKeyword || callee === 'require') && arg && ts.isStringLiteralLike(arg)) fromModule(arg.text);
      if (callee === 'eval') found.add('running text as code');
      if (/^(axios(\.\w+)?|(globalThis\.)?fetch|https?\.(get|request))$/.test(callee) && callee !== 'axios.isAxiosError') request = true;
    }
    if (ts.isNewExpression(node) && node.expression.getText() === 'Function') found.add('running text as code');
    if (ts.isIdentifier(node) && /^\$(query|execute)RawUnsafe$/.test(node.text)) found.add('unsafe SQL');
    if (ts.isPropertyAccessExpression(node) && node.getText() === 'Prisma.raw') found.add('Prisma.raw');
    if ((ts.isIdentifier(node) || ts.isStringLiteralLike(node) || ts.isTemplateHead(node)) && !/^secretRequest$/i.test(node.text) && SECRET.test(node.text)) secret = true;
    ts.forEachChild(node, visit);
  };
  visit(source);
  if (secret && request) found.add('a plain request next to a secret');
  return [...found];
}

const covers = (entry: string, file: string) => (entry.endsWith('*') ? file.startsWith(entry.slice(0, -1)) : file === entry);

describe('risky code', () => {
  const uses = readdirSync(SRC, { recursive: true, encoding: 'utf8' })
    .filter((f) => f.endsWith('.ts') && !f.endsWith('.test.ts'))
    .map((f) => ({ file: f.split(path.sep).join('/'), risks: riskyUses(readFileSync(path.join(SRC, f), 'utf8')) }));

  it('is only where it is listed', () => {
    expect(uses.length).toBeGreaterThan(100);
    const found = uses.flatMap(({ file, risks }) => risks.filter((r) => !Object.keys(ALLOWED[r]).some((e) => covers(e, file))).map((r) => `${file}: ${r}`));
    expect(found).toEqual([]);
  });

  it('is still where it is listed', () => {
    const listed = Object.entries(ALLOWED).flatMap(([risk, files]) => Object.keys(files).map((entry) => ({ risk, entry })));
    expect(listed.filter(({ risk, entry }) => !uses.some((u) => covers(entry, u.file) && u.risks.includes(risk)))).toEqual([]);
  });

  it('is recognized', () => {
    const cases: [string, string[]][] = [
      ['import { fork } from "node:child_process"', ['starting programs']],
      ['import type { ChildProcess } from "node:child_process"', []],
      ['prisma.$executeRawUnsafe(x)', ['unsafe SQL']],
      ['Prisma.sql`${Prisma.raw(x)}`', ['Prisma.raw']],
      ['eval(x)', ['running text as code']],
      ['await axios.get(url, { headers: { "x-api-key": key } })', ['a plain request next to a secret']],
      ['const t = process.env.NVD_API_KEY; await fetch(url)', ['a plain request next to a secret']],
      ['await axios.get(url, { headers: { Authorization: `Bearer ${t}` } })', ['a plain request next to a secret']],
      ['await axios.get(url)', []],
      ['import { secretRequest } from "./x.js"; await secretRequest({ headers: { apiKey: key } })', []],
      ['// axios.get(url, { headers: { apiKey } })', []],
    ];
    for (const [code, risks] of cases) expect(riskyUses(code), code).toEqual(risks);
  });
});
