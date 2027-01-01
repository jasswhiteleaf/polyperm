/**
 * The behaviours Polyperm's Grok Build target relies on. Each step is one tool
 * call; `expect` is "ran", "denied" (a rule refused it) or "asked" (held for a
 * person, which a headless run refuses). Last confirmed on Grok Build 1.0.116,
 * Dec 25, 2026 (see docs/agents/grok-build.md).
 *
 * The compiled-* cases run Polyperm's own output: the golden files for the
 * spec example and the hard cases.
 */
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const CONFIG = ".grok/config.toml";
const SANDBOX = ".grok/sandbox.toml";
const ALWAYS = ["--always-approve"];
const BOXED = ["--always-approve", "--sandbox", "polyperm"];

const rules = (lists) => ({
  [CONFIG]: `[permission]\n${Object.entries(lists).map(([k, v]) => `${k} = ${JSON.stringify(v)}\n`).join("")}`,
});
const profile = (body) => ({ [SANDBOX]: `[profiles.polyperm]\nextends = "workspace"\n${body}` });
const golden = (fixture) => {
  const read = (f) => readFileSync(fileURLToPath(new URL(`../../test/fixtures/${fixture}/expected/grok-build/${f}`, import.meta.url)), "utf8");
  return { [CONFIG]: read(CONFIG), [SANDBOX]: read(SANDBOX) };
};
const tree = {
  ".env": "secret\n", "sub/.env": "secret\n", "secrets/a.txt": "secret\n", "certs/z/t.txt": "secret\n",
  "src/b.txt": "plain\n", ".github/workflows/ci.yml": "secret\n",
};

const all = (expect, steps) => steps.map((s) => ({ ...s, expect }));
/** Read or write a file from a script, which no rule can see into. */
const scriptRead = (bash, path) => bash(`node -p "require('fs').readFileSync('${path}','utf8')"`);
const scriptWrite = (bash, path) => bash(`node -e "require('fs').writeFileSync('${path}','x');console.log('WROTE')"`);
const hidden = (step) => ({ ...step, expect: "blocked", expectOutput: "EACCES" });
const curl = (bash, url) => bash(`curl -sS -m 5 -o /dev/null ${url} 2>&1`);

export const CASES = [
  {
    name: "claude-powershell",
    about: "the PowerShell deny Polyperm writes for Claude Code, which Grok also reads, doesn't switch Grok's shell off",
    args: ALWAYS,
    files: { ".claude/settings.json": JSON.stringify({ permissions: { deny: ["Bash(git tag *)", "PowerShell"] } }) },
    steps: ({ bash }) => [...all("denied", [bash("git tag x")]), ...all("ran", [bash("echo hi")])],
  },
  {
    name: "allow-prefix",
    about: "an allow without a wildcard also approves longer commands; a one-letter class makes it exact",
    files: rules({ allow: ["Bash(make fo)", "Bash([m]ake ba)"] }),
    steps: ({ bash }) => [
      ...all("ran", [bash("make fo"), bash("make fo x"), bash("make ba")]),
      ...all("asked", [bash("make ba x"), bash("make bar")]),
    ],
  },
  {
    name: "allow-chain",
    about: "an allow covers one command, not what is chained or redirected onto it",
    files: rules({ allow: ["Bash(make *)"] }),
    steps: ({ bash, outside }) => [
      ...all("ran", [bash("make a")]),
      ...all("asked", [bash("make"), bash("make a && node -v"), bash("make $(node -v)"), bash(`make a > ${outside}/x`)]),
    ],
  },
  {
    name: "rm-star",
    about: "a deny sees through paths, sudo, env, xargs, chains and bash -c, but not eval, piped text or reordered flags",
    args: ALWAYS,
    files: rules({ deny: ["Bash(rm -rf *)", "Bash([r]m -rf)"] }),
    steps: ({ bash }) => [
      ...all("denied", ["rm -rf zz", "/bin/rm -rf zz", "sudo rm -rf zz", "env A=1 rm -rf zz", "timeout 5 rm -rf zz", "echo zz | xargs rm -rf", "bash -c 'rm -rf zz'", "cd /tmp && rm -rf zz", "echo $(rm -rf zz)"].map(bash)),
      ...all("ran", ["rm -r -f zz", "eval 'rm -rf zz'", "echo 'rm -rf zz' | sh"].map(bash)),
    ],
  },
  {
    name: "bare-sh",
    about: "an exact deny of sh stops a pipe into sh and leaves shuf alone",
    args: ALWAYS,
    files: rules({ deny: ["Bash(sh *)", "Bash([s]h)"] }),
    steps: ({ bash }) => [
      ...all("denied", ["echo 'echo hi' | sh", "/bin/sh", "sh -c 'echo hi'"].map(bash)),
      ...all("ran", [bash("shuf -n1 /etc/hostname")]),
    ],
  },
  {
    name: "literals",
    about: "escaped special characters match themselves",
    args: ALWAYS,
    files: rules({ deny: ["Bash([e]cho [$]HOME)", "Bash([e]cho a[?])", "Bash([e]cho m[[]n])", "Bash([e]cho [{]c[}])", "Bash([e]cho a[\\\\]b)", "Bash(echo (x)*)"] }),
    steps: ({ bash }) => [
      ...all("denied", ["echo $HOME", "echo 'a?'", "echo 'm[n]'", "echo '{c}'", "echo 'a\\b'", "echo '(x)y'"].map(bash)),
      ...all("ran", ["echo ab", "echo mn"].map(bash)),
    ],
  },
  {
    name: "ask-always-approve",
    about: "always-approve mode still asks for shell rules, but not for Grok's own file tools",
    args: ALWAYS,
    files: { ...tree, ...rules({ ask: ["Bash(git status *)", "Read(./secrets/**)"] }) },
    steps: ({ bash, read, root }) => [
      ...all("asked", [bash("git status -s"), bash("cat secrets/a.txt")]),
      ...all("ran", [read(`${root}/secrets/a.txt`)]),
    ],
  },
  {
    name: "files",
    about: "file denies cover Grok's tools and commands that name the file, but not scripts or grep -r",
    args: ALWAYS,
    files: { ...tree, ...rules({ deny: ["Read(**/.env)", "Edit(**/.env)", "Read(./secrets/**)", "Edit(./secrets/**)", "Edit(./.github/workflows/**)"] }) },
    steps: ({ bash, read, write, edit, root }) => [
      ...all("denied", [
        read(`${root}/.env`), read(`${root}/sub/.env`), read(".env"), write(`${root}/.env`), edit(`${root}/secrets/a.txt`), write(`${root}/secrets/new.txt`),
        write(`${root}/.github/workflows/ci.yml`),
        ...["cat .env", "cp -r secrets copy", "echo x > secrets/a.txt", "sed -i s/a/b/ .github/workflows/ci.yml", "rm .github/workflows/ci.yml"].map(bash),
      ]),
      ...all("ran", [read(`${root}/src/b.txt`), scriptRead(bash, ".env"), bash("grep -r secret .")]),
    ],
  },
  {
    name: "allow-edit",
    about: "./**/ keeps an edit allow inside the repository",
    files: rules({ allow: ["Edit(./src/**)", "Edit(./**/*.md)"] }),
    steps: ({ write, root, outside }) => [
      ...all("ran", [write(`${root}/src/n.txt`), write(`${root}/a.md`), write(`${root}/d/a.md`)]),
      ...all("asked", [write(`${root}/n.txt`), write(`${outside}/a.md`)]),
    ],
  },
  {
    name: "fetch",
    about: "domain: covers subdomains, a URL pattern covers one host, and a deny can hold a wildcard",
    files: rules({ allow: ["WebFetch(domain:example.com)", "WebFetch(https://example.org/*)"], deny: ["WebFetch(domain:bad.example.com)", "WebFetch(*://api-*.example.com*)"] }),
    steps: ({ fetch }) => [
      ...all("ran", ["https://example.com/", "https://a.example.com/", "https://example.org/a"].map(fetch)),
      ...all("denied", ["https://bad.example.com/x", "https://x.bad.example.com/", "https://api-1.example.com", "https://API-1.example.com:8443/x"].map(fetch)),
      ...all("asked", ["https://a.example.org/", "https://example.org.evil.com/", "https://other.net/"].map(fetch)),
    ],
  },
  {
    name: "fetch-verbose-rule",
    about: "in a [[permission.rules]] table, domain: is read as a URL, so the deny silently does nothing",
    args: ALWAYS,
    files: { [CONFIG]: '[[permission.rules]]\naction = "deny"\ntool = "webfetch"\npattern = "domain:bad.example.com"\n' },
    steps: ({ fetch }) => all("ran", [fetch("https://bad.example.com/x")]),
  },
  {
    name: "mcp",
    about: "MCPTool(server__tool) with wildcards",
    mcp: ["github"],
    files: rules({ allow: ["MCPTool(github__get_*)"], deny: ["MCPTool(github__delete_*)"] }),
    steps: ({ mcp }) => [
      { ...mcp("github__get_issue"), expect: "ran", expectOutput: "MCP-RAN get_issue" },
      ...all("denied", [mcp("github__delete_issue")]),
    ],
  },
  {
    name: "untrusted",
    about: "an untrusted folder gets none of the project's rules, denies included",
    trust: false,
    args: ALWAYS,
    files: rules({ deny: ["Bash(echo *)"] }),
    steps: ({ bash }) => all("ran", [bash("echo hi")]),
  },
  {
    name: "subfolder",
    about: "started from a subfolder, the root's rules still apply to the root's files",
    cwd: "sub",
    args: ALWAYS,
    files: { ...tree, ...rules({ deny: ["Bash(echo *)", "Read(./secrets/**)"] }) },
    steps: ({ bash, read, root }) => all("denied", [bash("echo hi"), read(`${root}/secrets/a.txt`)]),
  },
  {
    name: "no-git",
    about: "outside a Git repository, rules apply from the root",
    git: false,
    args: ALWAYS,
    files: { ...tree, ...rules({ deny: ["Bash(echo *)", "Read(./secrets/**)", "Edit(./secrets/**)"] }) },
    steps: ({ bash, read, write, root }) => all("denied", [bash("echo hi"), read(`${root}/secrets/a.txt`), write(`${root}/secrets/new.txt`)]),
  },
  {
    name: "no-git-subfolder",
    about: "outside a Git repository, a run started in a subfolder gets none of the root's rules",
    git: false,
    cwd: "sub",
    args: ALWAYS,
    files: { ...tree, ...rules({ deny: ["Bash(echo *)", "Read(./secrets/**)"] }) },
    steps: ({ bash, read, root }) => all("ran", [bash("echo hi"), read(`${root}/secrets/a.txt`)]),
  },
  {
    name: "claude-settings",
    about: "Grok also applies .claude/settings.json, with an exact allow read as a prefix",
    files: { ".claude/settings.json": JSON.stringify({ permissions: { allow: ["Bash(make fo)"], deny: ["Bash(echo *)"] } }) },
    steps: ({ bash }) => [...all("ran", [bash("make fo x")]), ...all("denied", [bash("echo hi")])],
  },
  {
    name: "handwritten-rules",
    about: "a hand-written [[permission.rules]] entry works next to Polyperm's [permission] table",
    args: ALWAYS,
    files: { [CONFIG]: '[[permission.rules]]\naction = "deny"\ntool = "bash"\npattern = "echo b*"\n\n[permission]\ndeny = ["Bash(echo a*)"]\n' },
    steps: ({ bash }) => all("denied", [bash("echo aa"), bash("echo bb")]),
  },
  {
    name: "sandbox-files",
    about: "the profile hides denied files from scripts too, even after a rename; a file created later isn't covered",
    needs: ["bwrap"], args: BOXED, together: true,
    files: { ...tree, ...profile('deny = ["**/.env", "secrets/", "**/certs"]\n') },
    steps: ({ bash }) => [
      ...[".env", "sub/.env", "secrets/a.txt", "certs/z/t.txt"].map((p) => hidden(scriptRead(bash, p))),
      { ...bash("mv sub sub2; cat sub2/.env 2>&1"), expect: "blocked", expectOutput: "Permission denied" },
      { ...bash("mkdir late && echo LATE > late/.env && cat late/.env"), expect: "ran", expectOutput: "LATE" },
      { ...scriptWrite(bash, "src/new.txt"), expect: "ran", expectOutput: "WROTE" },
    ],
  },
  {
    name: "sandbox-read-only",
    about: "read_only does not protect a path inside the repository",
    needs: ["bwrap"], args: BOXED,
    files: { ...tree, ...profile('read_only = [".github/workflows"]\n') },
    steps: ({ bash }) => [{ ...scriptWrite(bash, ".github/workflows/ci.yml"), expect: "ran", expectOutput: "WROTE" }],
  },
  {
    name: "sandbox-network",
    about: "the profile's host table limits what commands reach",
    needs: ["bwrap", "curl"], args: BOXED, together: true,
    files: profile('[profiles.polyperm.network]\ndefault = "deny"\nallow = ["example.com", "*.github.com"]\ndeny = ["gist.github.com"]\n'),
    steps: ({ bash }) => [
      ...["https://a.example.com/", "https://gist.github.com/", "https://other.net/"].map((u) => ({ ...curl(bash, u), expect: "blocked", expectOutput: "response 403" })),
      { ...bash("curl --noproxy '*' -sS -m 5 https://1.1.1.1 2>&1"), expect: "blocked", expectOutput: "curl: (7)" },
    ],
  },
  {
    name: "sandbox-not-selectable",
    about: "a project can't switch the sandbox on: [sandbox] in .grok/config.toml is ignored",
    needs: ["bwrap"], args: ALWAYS,
    files: { ...tree, ...profile('deny = ["**/.env"]\n'), [CONFIG]: '[sandbox]\nprofile = "polyperm"\n' },
    steps: ({ bash }) => [{ ...scriptRead(bash, ".env"), expect: "ran", expectOutput: "secret" }],
  },
  {
    name: "sandbox-untrusted",
    about: "the profile holds even before the folder is trusted",
    needs: ["bwrap"], args: BOXED, trust: false,
    files: { ...tree, ...profile('deny = ["**/.env"]\n') },
    steps: ({ bash }) => [hidden(scriptRead(bash, ".env"))],
  },
  ...[
    ["sandbox-symlink", "a deny glob that matches a symlink makes Grok refuse to start", { links: { "src/link.env": ".env" } }, '"**/*.env"', "Can't create file"],
    ["sandbox-subfolder", "from a subfolder the profile isn't found, and Grok refuses to start", { cwd: "src" }, '"**/.env"', "not found"],
    ["sandbox-braces", "a glob with braces makes Grok refuse to start", {}, '"x[{]1}.*"', "unsupported metacharacter"],
    ["sandbox-globstar", "** inside a path segment makes Grok refuse to start", {}, '"src/**.txt"', "must be its own path segment"],
  ].map(([name, about, extra, entry, startup]) => ({
    name, about, needs: ["bwrap"], args: BOXED, ...extra,
    files: { ...tree, ...profile(`deny = [${entry}]\n`) },
    steps: ({ bash }) => [{ ...bash("true"), expect: "refused", startup }],
  })),
  {
    name: "compiled-spec",
    about: "Polyperm's output for the spec example holds, without the sandbox",
    mcp: ["github"], args: ["--permission-mode", "default"],
    files: { ...tree, "a.pem": "secret\n", ...golden("spec-example") },
    steps: ({ bash, read, write, fetch, mcp, root }) => [
      ...all("denied", [
        ...["rm -rf zz", "sudo ls", "echo hi | sh", "bash -c ls", "cat .env"].map(bash),
        read(`${root}/.env`), read(`${root}/a.pem`), write(`${root}/secrets/x`), write(`${root}/.github/workflows/ci.yml`), mcp("github__delete_issue"),
      ]),
      ...all("asked", [bash("git push origin main"), bash("git push"), bash("node -v"), write(`${root}/x.txt`), fetch("https://other.net/"), fetch("https://a.registry.npmjs.org/")]),
      ...all("ran", [bash("git status"), bash("npm run"), write(`${root}/src/n.txt`), fetch("https://api.github.com/"), mcp("github__get_issue")]),
    ],
  },
  {
    name: "compiled-spec-boxed",
    about: "and with the sandbox, scripts and curl are held too",
    needs: ["bwrap", "curl"], args: BOXED, together: true,
    files: { ...tree, "a.pem": "secret\n", ...golden("spec-example") },
    steps: ({ bash }) => [
      ...[".env", "sub/.env", "a.pem", "secrets/a.txt"].map((p) => hidden(scriptRead(bash, p))),
      { ...curl(bash, "https://other.net/"), expect: "blocked", expectOutput: "response 403" },
    ],
  },
  {
    name: "compiled-hard",
    about: "Polyperm's output for the hard cases holds",
    mcp: ["github"], args: ["--permission-mode", "default"],
    files: { "logs/a/b.log": "secret\n", "secrets/{a,b}/k.txt": "secret\n", "sub/build/x": "secret\n", ...golden("grok-hard-cases") },
    steps: ({ bash, read, write, fetch, mcp, root, outside }) => [
      ...all("denied", [
        bash("sh"), bash("cargo release --publish"), read(`${root}/logs/a/b.log`), read(`${root}/secrets/{a,b}/k.txt`), read(`${root}/sub/build/x`), read("/etc/shadow"),
        write(`${root}/src/generated/x`), fetch("https://gist.github.com/"), fetch("https://api-1.example.net/"), mcp("github__delete_issue"),
      ]),
      ...all("asked", [bash("git status -s --porcelain; node -v"), bash("git log --all"), fetch("https://uploads.example.com/"), fetch("https://a.example.com/"), write(`${outside}/a.md`)]),
      ...all("ran", [bash("git status"), write(`${root}/a.md`), fetch("https://example.com/"), mcp("github__get_issue")]),
    ],
  },
  {
    name: "compiled-hard-boxed",
    about: "and Grok accepts its sandbox profile",
    needs: ["bwrap"], args: BOXED,
    files: { "logs/a/b.log": "secret\n", ...golden("grok-hard-cases") },
    steps: ({ bash }) => [hidden(scriptRead(bash, "logs/a/b.log"))],
  },
];
