#!/usr/bin/env node
// ego-browser (Linux minimal host) — see ../README.md for scope and the
// security model. Subcommands: nodejs (script on stdin), skill, --version.

import { LinuxHost, VERSION } from "../src/host.mjs";

const GUIDE = `ego-browser usage guide (Linux minimal host ${VERSION})

Run a script:
  ego-browser nodejs <<'EOF'
  const task = await createTaskSpace("inspect example page");
  const page = task.page("p1");
  await page.goto("https://example.com");
  console.log(await page.snapshot());
  EOF

Finish in a new round:
  ego-browser nodejs <<'EOF'
  const task = await useTaskSpace("inspect example page");
  await task.finish({ keep: [] });
  EOF

API: createTaskSpace(name), useTaskSpace(nameOrId), listTaskSpaces(),
task.page(label), task.newPage(), task.pages(), task.tabs(),
task.finish({ keep }), page.goto(url), page.snapshot({ scope }),
page.evaluate(expr), page.screenshot({ path }), page.waitForSelector(css),
page.waitForFunction(fn, arg), page.click(css), page.fill(css, value),
page.url(), page.title(), page.close().

Limits: headless only; pages do not persist across rounds (the profile
directory does, until finish deletes it); no logged-in state import;
private/loopback requests are refused unless EGO_ALLOW_PRIVATE=1.
The stdin script runs with full local Node.js privileges; treat script
generation as code execution.
`;

async function readStdin() {
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  return Buffer.concat(chunks).toString("utf8");
}

async function runScript(source) {
  const host = new LinuxHost();
  const api = {
    createTaskSpace: (name) => host.createTaskSpace(name),
    useTaskSpace: (nameOrId) => host.useTaskSpace(nameOrId),
    listTaskSpaces: () => host.listTaskSpaces(),
    claimTaskSpace: (nameOrId) => host.useTaskSpace(nameOrId),
    takeOverTaskSpace: (nameOrId) => host.useTaskSpace(nameOrId),
    handOffTaskSpace: async () => ({ done: false, skipped: "headless-linux-host" }),
    console,
  };
  const names = Object.keys(api);
  const fn = new Function(
    ...names,
    `"use strict"; return (async () => {\n${source}\n})();`,
  );
  try {
    await fn(...names.map((n) => api[n]));
  } finally {
    const line = host.statusLine();
    await host.shutdown();
    if (line) console.log(line);
  }
}

const [command, ...rest] = process.argv.slice(2);
try {
  if (command === "nodejs") {
    if (rest.length > 0) throw new Error("nodejs takes the script on stdin only");
    await runScript(await readStdin());
  } else if (command === "skill") {
    console.log(GUIDE);
  } else if (command === "--version" || command === "version") {
    console.log(`ego-browser ${VERSION}`);
  } else if (command === "--help" || command === "help" || command === undefined) {
    console.log("Usage: ego-browser <nodejs|skill|--version>\n\n" + GUIDE);
  } else {
    console.error(`unknown command: ${command}`);
    process.exit(2);
  }
} catch (error) {
  console.error(`ego-browser: ${error.message}`);
  process.exit(1);
}
