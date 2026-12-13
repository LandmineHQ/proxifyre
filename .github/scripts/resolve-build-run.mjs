// Resolves the Build workflow run that produced the artifact for a release tag.
//
// The Release workflow must never publish bytes that were not produced by a
// successful `build.yml` run on `main` for the exact commit the tag points at.
// This resolver performs that binding with a fixed number of API queries: the
// tag commit is looked up once, the workflow identity is looked up once, and the
// run list is queried once. It never polls and never waits, so a missing or
// still-running build fails the release immediately instead of hanging.

import fs from "node:fs";
import { pathToFileURL } from "node:url";

const BUILD_WORKFLOW_FILE = "build.yml";
const BUILD_WORKFLOW_PATH = ".github/workflows/build.yml";
const BUILD_BRANCH = "main";
const VERSION_PATTERN = /^v?[0-9]+\.[0-9]+\.[0-9]+([+-][0-9A-Za-z.-]+)?$/;
const SHA_PATTERN = /^[0-9a-f]{40}$/;
const API_ROOT = "https://api.github.com";

export class ReleaseResolutionError extends Error {
    constructor(message) {
        super(message);
        this.name = "ReleaseResolutionError";
    }
}

export function validateVersion(version) {
    if (typeof version !== "string" || !VERSION_PATTERN.test(version)) {
        throw new ReleaseResolutionError(
            `version '${version}' is not a semantic version such as v3.0.4 or 3.0.4-rc.1`,
        );
    }
    return version;
}

function requireEnv(env, name) {
    const value = env?.[name];
    if (typeof value !== "string" || value.trim() === "") {
        throw new ReleaseResolutionError(`environment variable ${name} is required`);
    }
    return value.trim();
}

function requireSha(value, description) {
    const normalized = String(value ?? "").trim().toLowerCase();
    if (!SHA_PATTERN.test(normalized)) {
        throw new ReleaseResolutionError(
            `${description} '${value}' is not a 40-character commit SHA`,
        );
    }
    return normalized;
}

function newestFirst(left, right) {
    const byCreatedAt = String(right.created_at).localeCompare(String(left.created_at));
    return byCreatedAt !== 0 ? byCreatedAt : right.id - left.id;
}

export function createGitHubClient({ token, repository, apiRoot = API_ROOT, fetchImpl = fetch }) {
    if (typeof fetchImpl !== "function") {
        throw new ReleaseResolutionError("a fetch implementation is required");
    }

    async function request(path, { allowNotFound = false } = {}) {
        const response = await fetchImpl(`${apiRoot}${path}`, {
            headers: {
                Accept: "application/vnd.github+json",
                Authorization: `Bearer ${token}`,
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "proxifyre-release-resolver",
            },
        });

        if (allowNotFound && response.status === 404) {
            return null;
        }

        if (!response.ok) {
            const body = (await response.text()).slice(0, 300);
            throw new ReleaseResolutionError(
                `GitHub API request ${path} failed with ${response.status} ${response.statusText}: ${body}`,
            );
        }

        return await response.json();
    }

    let workflowPromise;

    return {
        async resolveTagCommit(tag) {
            const ref = await request(
                `/repos/${repository}/git/ref/tags/${encodeURIComponent(tag)}`,
                { allowNotFound: true },
            );

            if (ref === null) {
                throw new ReleaseResolutionError(
                    `tag '${tag}' does not exist in ${repository}; push the tag before releasing it`,
                );
            }

            if (ref.object?.type === "commit") {
                return requireSha(ref.object.sha, `tag '${tag}' target`);
            }

            if (ref.object?.type === "tag") {
                const annotated = await request(`/repos/${repository}/git/tags/${ref.object.sha}`);
                return requireSha(annotated.object?.sha, `annotated tag '${tag}' target`);
            }

            throw new ReleaseResolutionError(
                `tag '${tag}' points at an unsupported git object type '${ref.object?.type}'`,
            );
        },

        async getBuildWorkflow() {
            workflowPromise ??= (async () => {
                const workflow = await request(
                    `/repos/${repository}/actions/workflows/${BUILD_WORKFLOW_FILE}`,
                );

                if (!Number.isInteger(workflow?.id) || workflow?.path !== BUILD_WORKFLOW_PATH) {
                    throw new ReleaseResolutionError(
                        `workflow '${BUILD_WORKFLOW_FILE}' resolved to path '${workflow?.path}' instead of '${BUILD_WORKFLOW_PATH}'`,
                    );
                }

                return workflow;
            })();

            return await workflowPromise;
        },

        async getRun(runId) {
            return await request(`/repos/${repository}/actions/runs/${runId}`);
        },

        async listBuildRunsForCommit({ headSha, workflowId }) {
            const runs = await request(
                `/repos/${repository}/actions/workflows/${workflowId}/runs?head_sha=${headSha}&event=push&per_page=100`,
            );

            if (!Array.isArray(runs?.workflow_runs)) {
                throw new ReleaseResolutionError(
                    `workflow ${workflowId} run list did not include workflow_runs`,
                );
            }

            return runs.workflow_runs;
        },
    };
}

export function isBuildRunForCommit(run, { headSha, workflowId }) {
    return (
        run?.workflow_id === workflowId &&
        run?.path === BUILD_WORKFLOW_PATH &&
        run?.event === "push" &&
        run?.head_branch === BUILD_BRANCH &&
        run?.head_sha === headSha
    );
}

export function describeRun(run) {
    return `run ${run.id} (workflow '${run.workflow_id}', path '${run.path}', event '${run.event}', head_branch '${run.head_branch}', head_sha '${run.head_sha}', ${run.status}/${run.conclusion})`;
}

export function assertRunSucceeded(run) {
    if (run.status !== "completed") {
        throw new ReleaseResolutionError(
            `${describeRun(run)} is still running; publish only an already-successful ${BUILD_WORKFLOW_FILE} run`,
        );
    }

    if (run.conclusion !== "success") {
        throw new ReleaseResolutionError(
            `${describeRun(run)} concluded '${run.conclusion}' instead of success`,
        );
    }

    return run;
}

export function selectSuccessfulRun(runs, expected) {
    const candidates = runs.filter(run => isBuildRunForCommit(run, expected));

    if (candidates.length === 0) {
        throw new ReleaseResolutionError(
            `commit ${expected.headSha} has no ${BUILD_WORKFLOW_FILE} push run on '${BUILD_BRANCH}'; run the Build workflow on ${BUILD_BRANCH} before releasing this commit (no run was searched for or awaited)`,
        );
    }

    const successful = candidates
        .filter(run => run.status === "completed" && run.conclusion === "success")
        .sort(newestFirst);

    if (successful.length === 0) {
        const newest = [...candidates].sort(newestFirst)[0];
        throw new ReleaseResolutionError(
            `commit ${expected.headSha} has no successful ${BUILD_WORKFLOW_FILE} push run on '${BUILD_BRANCH}': newest run is ${describeRun(newest)}; finish or fix the Build workflow, then release this commit`,
        );
    }

    return successful[0];
}

export async function resolveReleaseRun({
    version,
    buildId,
    pushedSha,
    repository,
    token,
    apiRoot = API_ROOT,
    fetchImpl = fetch,
}) {
    validateVersion(version);

    const manualId = String(buildId ?? "").trim();
    if (manualId !== "" && !/^[0-9]+$/.test(manualId)) {
        throw new ReleaseResolutionError(
            `build_id '${manualId}' is not a numeric GitHub Actions run ID`,
        );
    }

    const client = createGitHubClient({ token, repository, apiRoot, fetchImpl });

    const [tagSha, workflow] = await Promise.all([
        client.resolveTagCommit(version),
        client.getBuildWorkflow(),
    ]);

    const triggeredSha = String(pushedSha ?? "").trim();
    if (triggeredSha !== "") {
        const expected = requireSha(triggeredSha, "workflow trigger commit");
        if (expected !== tagSha) {
            throw new ReleaseResolutionError(
                `tag '${version}' points at ${tagSha} but the workflow was triggered by ${expected}`,
            );
        }
    }

    const expected = { headSha: tagSha, workflowId: workflow.id };

    let run;
    if (manualId === "") {
        const runs = await client.listBuildRunsForCommit(expected);
        run = selectSuccessfulRun(runs, expected);
    } else {
        run = await client.getRun(Number(manualId));
        if (!isBuildRunForCommit(run, expected)) {
            throw new ReleaseResolutionError(
                `run ${manualId} is not a ${BUILD_WORKFLOW_FILE} push run on '${BUILD_BRANCH}' for commit ${tagSha}: ${describeRun(run)}`,
            );
        }

        assertRunSucceeded(run);
    }

    return {
        runId: String(run.id),
        headSha: run.head_sha,
        shortSha: String(run.head_sha).slice(0, 7),
        runUrl: `https://github.com/${repository}/actions/runs/${run.id}`,
        tag: version,
    };
}

export function writeOutputs(result, { outputPath, summaryPath } = {}) {
    if (outputPath) {
        fs.appendFileSync(
            outputPath,
            [
                `run_id=${result.runId}`,
                `head_sha=${result.headSha}`,
                `short_sha=${result.shortSha}`,
                `run_url=${result.runUrl}`,
            ].join("\n") + "\n",
            "utf8",
        );
    }

    if (summaryPath) {
        fs.appendFileSync(
            summaryPath,
            [
                "### Build run resolved",
                "",
                `- Tag: \`${result.tag}\``,
                `- Commit: \`${result.headSha}\``,
                `- Build run: [${result.runId}](${result.runUrl})`,
                "",
            ].join("\n"),
            "utf8",
        );
    }

    return result;
}

async function main(env = process.env) {
    const version = requireEnv(env, "VERSION");
    const repository = requireEnv(env, "REPOSITORY");
    const token = requireEnv(env, "GITHUB_TOKEN");

    const result = await resolveReleaseRun({
        version,
        buildId: env.BUILD_ID ?? "",
        pushedSha: env.PUSHED_SHA ?? "",
        repository,
        token,
    });

    console.log(`Resolved ${version} to ${BUILD_WORKFLOW_FILE} run ${result.runId} (${result.headSha})`);
    writeOutputs(result, {
        outputPath: env.GITHUB_OUTPUT,
        summaryPath: env.GITHUB_STEP_SUMMARY,
    });

    return result;
}

const entryPoint = process.argv[1];
if (entryPoint && import.meta.url === pathToFileURL(entryPoint).href) {
    main().catch(error => {
        const message = error instanceof Error ? error.message : String(error);
        console.error(`::error::${message}`);
        process.exit(1);
    });
}
