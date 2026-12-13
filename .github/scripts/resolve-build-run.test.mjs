// Unit tests for the release run resolver.
//
// The resolver's whole purpose is to refuse a release whose bytes cannot be
// traced to a successful `build.yml` push run on `main` for the tagged commit.
// Every rejection path therefore has a test, and the tests assert the query
// count so a future change cannot reintroduce polling or an extra run lookup.

import assert from "node:assert/strict";
import http from "node:http";
import { after, before, describe, it } from "node:test";

import {
    ReleaseResolutionError,
    createGitHubClient,
    describeRun,
    isBuildRunForCommit,
    resolveReleaseRun,
    selectSuccessfulRun,
    validateVersion,
    writeOutputs,
} from "./resolve-build-run.mjs";

const REPOSITORY = "owner/repo";
const TOKEN = "test-token";
const TAG = "v4.0.0";
const TAG_SHA = "a".repeat(40);
const OTHER_SHA = "b".repeat(40);
const WORKFLOW_ID = 42;
const BUILD_PATH = ".github/workflows/build.yml";

function runFixture(overrides = {}) {
    return {
        id: 1001,
        workflow_id: WORKFLOW_ID,
        path: BUILD_PATH,
        event: "push",
        head_branch: "main",
        head_sha: TAG_SHA,
        status: "completed",
        conclusion: "success",
        created_at: "2026-12-01T00:00:00Z",
        ...overrides,
    };
}

// Minimal GitHub API stand-in. `state` decides what each route answers and
// `requests` records every call so tests can assert query counts.
async function startApi(state = {}) {
    const requests = [];
    const server = http.createServer((request, response) => {
        const url = new URL(request.url, "http://127.0.0.1");
        requests.push({ path: url.pathname, query: Object.fromEntries(url.searchParams) });

        const send = (status, body) => {
            const payload = JSON.stringify(body);
            response.writeHead(status, {
                "content-type": "application/json",
                "content-length": Buffer.byteLength(payload),
            });
            response.end(payload);
        };

        if (request.headers.authorization !== `Bearer ${TOKEN}`) {
            send(401, { message: "Bad credentials" });
            return;
        }

        const tagRef = `/repos/${REPOSITORY}/git/ref/tags/`;
        if (url.pathname.startsWith(tagRef)) {
            if (state.tagMissing) {
                send(404, { message: "Not Found" });
                return;
            }

            const sha = state.tagObjectType === "tag" ? "c".repeat(40) : TAG_SHA;
            send(200, {
                ref: `refs/tags/${decodeURIComponent(url.pathname.slice(tagRef.length))}`,
                object: { type: state.tagObjectType ?? "commit", sha },
            });
            return;
        }

        if (url.pathname.startsWith(`/repos/${REPOSITORY}/git/tags/`)) {
            send(200, { object: { type: "commit", sha: TAG_SHA } });
            return;
        }

        if (url.pathname === `/repos/${REPOSITORY}/actions/workflows/build.yml`) {
            send(200, {
                id: WORKFLOW_ID,
                path: state.workflowPath ?? BUILD_PATH,
                name: "Build",
            });
            return;
        }

        const runList = url.pathname.match(
            new RegExp(`^/repos/${REPOSITORY}/actions/workflows/(\\d+)/runs$`),
        );
        if (runList) {
            send(200, { total_count: (state.runs ?? []).length, workflow_runs: state.runs ?? [] });
            return;
        }

        const singleRun = url.pathname.match(new RegExp(`^/repos/${REPOSITORY}/actions/runs/(\\d+)$`));
        if (singleRun) {
            const run = (state.runsById ?? {})[singleRun[1]];
            if (!run) {
                send(404, { message: "Not Found" });
                return;
            }

            send(200, run);
            return;
        }

        send(404, { message: `unexpected path ${url.pathname}` });
    });

    await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
    const { port } = server.address();

    return {
        apiRoot: `http://127.0.0.1:${port}`,
        requests,
        countRequests: pattern => requests.filter(entry => pattern.test(entry.path)).length,
        close: () => new Promise(resolve => server.close(resolve)),
    };
}

function resolveWith(api, overrides = {}) {
    return resolveReleaseRun({
        version: TAG,
        buildId: "",
        pushedSha: "",
        repository: REPOSITORY,
        token: TOKEN,
        apiRoot: api.apiRoot,
        ...overrides,
    });
}

describe("validateVersion", () => {
    it("accepts semantic versions with and without a v prefix", () => {
        for (const version of ["v3.0.4", "3.0.4", "v4.0.0-beta", "3.0.4-rc.1", "v1.2.3+build.5"]) {
            assert.equal(validateVersion(version), version);
        }
    });

    it("rejects malformed versions", () => {
        for (const version of ["", "3.0", "v3", "v3.0.4.1", "release-3.0.4", "../3.0.4", null, undefined]) {
            assert.throws(() => validateVersion(version), ReleaseResolutionError);
        }
    });
});

describe("isBuildRunForCommit", () => {
    const expected = { headSha: TAG_SHA, workflowId: WORKFLOW_ID };

    it("accepts a build push run on main for the tagged commit", () => {
        assert.equal(isBuildRunForCommit(runFixture(), expected), true);
    });

    it("rejects another workflow, path, event, branch, or commit", () => {
        const rejected = [
            runFixture({ workflow_id: WORKFLOW_ID + 1 }),
            runFixture({ path: ".github/workflows/release.yml" }),
            runFixture({ event: "workflow_dispatch" }),
            runFixture({ head_branch: "feature/x" }),
            runFixture({ head_sha: OTHER_SHA }),
        ];

        for (const run of rejected) {
            assert.equal(isBuildRunForCommit(run, expected), false, describeRun(run));
        }
    });
});

describe("selectSuccessfulRun", () => {
    const expected = { headSha: TAG_SHA, workflowId: WORKFLOW_ID };

    it("ignores a tag-event run for the same commit and selects the main push run", () => {
        const tagRun = runFixture({ id: 2002, event: "push", head_branch: "v4.0.0" });
        const mainRun = runFixture({ id: 2001 });
        assert.equal(selectSuccessfulRun([tagRun, mainRun], expected).id, 2001);
    });

    it("selects the newest successful run", () => {
        const older = runFixture({ id: 3001, created_at: "2026-12-01T00:00:00Z" });
        const newer = runFixture({ id: 3002, created_at: "2026-12-02T00:00:00Z" });
        assert.equal(selectSuccessfulRun([older, newer], expected).id, 3002);
    });

    it("skips a newer failed run in favour of an earlier success", () => {
        const failed = runFixture({ id: 4002, conclusion: "failure", created_at: "2026-12-03T00:00:00Z" });
        const passed = runFixture({ id: 4001, created_at: "2026-12-01T00:00:00Z" });
        assert.equal(selectSuccessfulRun([failed, passed], expected).id, 4001);
    });

    it("fails immediately when the commit has no run at all", () => {
        assert.throws(
            () => selectSuccessfulRun([], expected),
            /no build\.yml push run on 'main'/,
        );
    });

    it("fails when every candidate is still running", () => {
        const queued = runFixture({ status: "in_progress", conclusion: null });
        assert.throws(() => selectSuccessfulRun([queued], expected), /has no successful/);
    });

    it("fails when every candidate failed", () => {
        const failed = runFixture({ conclusion: "failure" });
        assert.throws(() => selectSuccessfulRun([failed], expected), /has no successful/);
    });
});

describe("createGitHubClient", () => {
    let api;

    before(async () => {
        api = await startApi({ tagObjectType: "tag" });
    });

    after(async () => {
        await api.close();
    });

    it("resolves the commit behind an annotated tag", async () => {
        const client = createGitHubClient({
            token: TOKEN,
            repository: REPOSITORY,
            apiRoot: api.apiRoot,
        });
        assert.equal(await client.resolveTagCommit(TAG), TAG_SHA);
    });

    it("rejects a workflow whose path is not the build workflow", async () => {
        const renamed = await startApi({ workflowPath: ".github/workflows/ci.yml" });
        try {
            const client = createGitHubClient({
                token: TOKEN,
                repository: REPOSITORY,
                apiRoot: renamed.apiRoot,
            });
            await assert.rejects(() => client.getBuildWorkflow(), /instead of/);
        } finally {
            await renamed.close();
        }
    });
});

describe("resolveReleaseRun", () => {
    it("resolves an annotated tag to its single successful build run", async () => {
        const api = await startApi({ tagObjectType: "tag", runs: [runFixture()] });
        try {
            const result = await resolveWith(api);
            assert.deepEqual(result, {
                runId: "1001",
                headSha: TAG_SHA,
                shortSha: TAG_SHA.slice(0, 7),
                runUrl: `https://github.com/${REPOSITORY}/actions/runs/1001`,
                tag: TAG,
            });
            assert.equal(api.countRequests(/\/actions\/workflows\/\d+\/runs$/), 1);
            const list = api.requests.find(entry => /\/runs$/.test(entry.path));
            assert.deepEqual(list.query, { head_sha: TAG_SHA, event: "push", per_page: "100" });
        } finally {
            await api.close();
        }
    });

    it("accepts a lightweight tag whose trigger commit matches the tag", async () => {
        const api = await startApi({ runs: [runFixture()] });
        try {
            assert.equal((await resolveWith(api, { pushedSha: TAG_SHA })).runId, "1001");
        } finally {
            await api.close();
        }
    });

    it("rejects a trigger commit that does not match the tag", async () => {
        const api = await startApi({ runs: [runFixture()] });
        try {
            await assert.rejects(() => resolveWith(api, { pushedSha: OTHER_SHA }), /does not match|points at/);
            assert.equal(api.countRequests(/\/runs$/), 0);
        } finally {
            await api.close();
        }
    });

    it("fails closed without polling when the commit has no build run", async () => {
        const api = await startApi({ runs: [] });
        try {
            await assert.rejects(() => resolveWith(api), /no build\.yml push run on 'main'/);
            assert.equal(api.countRequests(/\/actions\/runs\/\d+$/), 0);
            assert.equal(api.countRequests(/\/runs$/), 1);
        } finally {
            await api.close();
        }
    });

    it("rejects a run that is still in progress", async () => {
        const api = await startApi({
            runs: [runFixture({ status: "in_progress", conclusion: null })],
        });
        try {
            await assert.rejects(() => resolveWith(api), /has no successful/);
        } finally {
            await api.close();
        }
    });

    it("rejects a failed run", async () => {
        const api = await startApi({ runs: [runFixture({ conclusion: "failure" })] });
        try {
            await assert.rejects(() => resolveWith(api), /has no successful/);
        } finally {
            await api.close();
        }
    });

    it("accepts an explicit build_id without listing runs", async () => {
        const api = await startApi({ runsById: { 1001: runFixture() } });
        try {
            const result = await resolveWith(api, { buildId: "1001" });
            assert.equal(result.runId, "1001");
            assert.equal(api.countRequests(/\/workflows\/\d+\/runs$/), 0);
        } finally {
            await api.close();
        }
    });

    it("rejects an explicit build_id from another commit", async () => {
        const api = await startApi({ runsById: { 1001: runFixture({ head_sha: OTHER_SHA }) } });
        try {
            await assert.rejects(() => resolveWith(api, { buildId: "1001" }), /is not a build\.yml/);
        } finally {
            await api.close();
        }
    });

    it("rejects an explicit build_id that was triggered by a tag", async () => {
        const api = await startApi({ runsById: { 1001: runFixture({ head_branch: "v4.0.0" }) } });
        try {
            await assert.rejects(() => resolveWith(api, { buildId: "1001" }), /is not a build\.yml/);
        } finally {
            await api.close();
        }
    });

    it("rejects an explicit build_id that failed", async () => {
        const api = await startApi({ runsById: { 1001: runFixture({ conclusion: "failure" }) } });
        try {
            await assert.rejects(() => resolveWith(api, { buildId: "1001" }), /concluded 'failure'/);
        } finally {
            await api.close();
        }
    });

    it("rejects an explicit build_id that is still running", async () => {
        const api = await startApi({
            runsById: { 1001: runFixture({ status: "queued", conclusion: null }) },
        });
        try {
            await assert.rejects(() => resolveWith(api, { buildId: "1001" }), /is still running/);
        } finally {
            await api.close();
        }
    });

    it("rejects a non-numeric build_id before any request", async () => {
        const api = await startApi({ runsById: { 1001: runFixture() } });
        try {
            await assert.rejects(() => resolveWith(api, { buildId: "latest" }), /not a numeric/);
            assert.equal(api.requests.length, 0);
        } finally {
            await api.close();
        }
    });

    it("reports a missing tag", async () => {
        const api = await startApi({ tagMissing: true });
        try {
            await assert.rejects(() => resolveWith(api), /does not exist/);
        } finally {
            await api.close();
        }
    });
});

describe("writeOutputs", () => {
    it("appends step outputs and a summary", async () => {
        const { mkdtempSync, readFileSync, rmSync } = await import("node:fs");
        const { tmpdir } = await import("node:os");
        const { join } = await import("node:path");
        const directory = mkdtempSync(join(tmpdir(), "resolve-build-run-"));
        const outputPath = join(directory, "output.txt");
        const summaryPath = join(directory, "summary.md");

        try {
            writeOutputs(
                {
                    runId: "1001",
                    headSha: TAG_SHA,
                    shortSha: TAG_SHA.slice(0, 7),
                    runUrl: `https://github.com/${REPOSITORY}/actions/runs/1001`,
                    tag: TAG,
                },
                { outputPath, summaryPath },
            );

            const output = readFileSync(outputPath, "utf8");
            assert.match(output, /^run_id=1001$/m);
            assert.match(output, /^head_sha=aaaaaaaa/m);
            assert.match(output, /^short_sha=aaaaaaa$/m);
            assert.match(output, /^run_url=https:\/\/github\.com\/owner\/repo\/actions\/runs\/1001$/m);

            const summary = readFileSync(summaryPath, "utf8");
            assert.match(summary, /### Build run resolved/);
            assert.match(summary, /\[1001\]\(https:\/\/github\.com\/owner\/repo\/actions\/runs\/1001\)/);
        } finally {
            rmSync(directory, { recursive: true, force: true });
        }
    });
});
