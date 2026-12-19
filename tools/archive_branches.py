"""Point every PalomarArchive repository's `palomar` branch at its newest registration.

Registration moves the branch as each version is finalized. This catches up the
repositories preserved before it did, and sets the branch as the default branch
where it is not already. Setting a default branch needs repository
administration, which the archive account no longer holds once a repository is
set up, so this runs with an organization owner's own `gh` login.

Archive copies hold only registered commits. The branch is only ever pointed at
a commit the repository already holds under the newest registered record's
preservation tag, read back from that repository before anything is written.
Nothing is fetched from a source repository or pushed.

Dry run by default, and read-only then. `--apply` writes.

    python3 tools/archive_branches.py --database ../PalomarDatabase
    python3 tools/archive_branches.py --database ../PalomarDatabase --apply
"""

from __future__ import annotations

import argparse
import collections
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from palomar_reviewer import cli
from palomar_reviewer.errors import ReviewerError

ORG = cli.ARCHIVE_OWNER
BRANCH = cli.ARCHIVE_BRANCH
PAGE = 100
TAG_BATCH = 50


def operator_api(
    endpoint: str,
    *,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    command = ["gh", "api", "--method", method, endpoint]
    if body is not None:
        command.extend(["--input", "-"])
    return cli.run(command, input_text=json.dumps(body) if body is not None else None, check=check)


def graphql(query: str, **variables: str) -> dict[str, Any]:
    command = ["gh", "api", "graphql", "-f", f"query={query}"]
    for key, value in variables.items():
        command.extend(["-f", f"{key}={value}"])
    result = json.loads(cli.run(command).stdout)
    if result.get("errors"):
        raise ReviewerError(f"GraphQL errors: {json.dumps(result['errors'])[:1000]}")
    return result["data"]


def newest_targets(database: Path) -> dict[str, dict[str, Any]]:
    """For each archive repository, the newest registered version's commit."""
    newest: dict[str, dict[str, Any]] = {}
    for path in sorted((database / "entries").glob("*.json")):
        record = json.loads(path.read_text(encoding="utf-8"))
        if record.get("status") != "registered":
            continue
        order = (str(record["registered_at"]), str(record["id"]), int(record["version"]))
        for repository, target in cli.archive_branch_targets(record).items():
            key = repository.casefold()
            if key not in newest or order > newest[key]["order"]:
                newest[key] = {
                    **target,
                    "repository": repository,
                    "order": order,
                    "entry": f"{record['id']}-v{record['version']}",
                }
    return newest


def archive_repositories() -> list[dict[str, Any]]:
    query = f"""query($cursor: String) {{ organization(login: "{ORG}") {{
      repositories(first: {PAGE}, after: $cursor) {{
        pageInfo {{ hasNextPage endCursor }}
        nodes {{ name visibility isArchived isFork defaultBranchRef {{ name }}
          branch: ref(qualifiedName: "refs/heads/{BRANCH}") {{ target {{ oid }} }} }} }} }} }}"""
    repositories: list[dict[str, Any]] = []
    cursor: str | None = None
    while True:
        data = graphql(query, **({"cursor": cursor} if cursor else {}))
        page = data["organization"]["repositories"]
        repositories.extend(page["nodes"])
        if not page["pageInfo"]["hasNextPage"]:
            return repositories
        cursor = page["pageInfo"]["endCursor"]


def tag_commits(items: list[tuple[str, str]]) -> dict[tuple[str, str], str | None]:
    """What each (repository name, tag ref) names in the archive, read in batches."""
    found: dict[tuple[str, str], str | None] = {}
    for start in range(0, len(items), TAG_BATCH):
        batch = items[start : start + TAG_BATCH]
        fields = "\n".join(
            f'r{index}: repository(owner: "{ORG}", name: {json.dumps(name)}) '
            f"{{ ref(qualifiedName: {json.dumps(ref)}) {{ target {{ oid }} }} }}"
            for index, (name, ref) in enumerate(batch)
        )
        data = graphql(f"query {{ {fields} }}")
        for index, item in enumerate(batch):
            node = data.get(f"r{index}") or {}
            found[item] = ((node.get("ref") or {}).get("target") or {}).get("oid")
    return found


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--database", type=Path, required=True, help="a PalomarDatabase checkout")
    parser.add_argument("--apply", action="store_true", help="write; the default is a dry run")
    args = parser.parse_args(argv)

    targets = newest_targets(args.database)
    repositories = archive_repositories()
    counts: collections.Counter[str] = collections.Counter()
    planned: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for repository in repositories:
        if repository["visibility"] != "PUBLIC":
            counts["skipped: not public"] += 1
            continue
        if repository["isArchived"]:
            counts["skipped: archived on GitHub (read-only)"] += 1
            continue
        target = targets.get(f"{ORG}/{repository['name']}".casefold())
        if target is None:
            counts["skipped: no registered entry names it"] += 1
            continue
        planned.append((repository, target))
    seen = {f"{ORG}/{repository['name']}".casefold() for repository in repositories}
    counts["registered archive repositories missing from the organization"] = sum(
        1 for key in targets if key not in seen
    )

    tags = tag_commits([(repository["name"], target["ref"]) for repository, target in planned])
    failures = 0
    for repository, target in planned:
        name = repository["name"]
        kind = "fork" if repository["isFork"] else "plain"
        if tags.get((name, target["ref"])) != target["commit"]:
            counts["skipped: newest registered tag missing or different"] += 1
            print(f"{ORG}/{name}: {target['ref']} does not name {target['commit']}", file=sys.stderr)
            continue
        current = ((repository.get("branch") or {}).get("target") or {}).get("oid")
        default = (repository.get("defaultBranchRef") or {}).get("name")
        branch_action = (
            "unchanged" if current == target["commit"] else "create" if current is None else "move"
        )
        # A first branch in a repository with none becomes its default.
        needs_default = default != BRANCH and not (branch_action == "create" and default is None)
        counts[f"{kind}: branch {branch_action}"] += 1
        if needs_default:
            counts[f"{kind}: set default branch (was {default or 'none'})"] += 1
        if not args.apply:
            continue
        full_name = f"{ORG}/{name}"
        try:
            cli.point_archive_branch(operator_api, full_name, target["commit"], target["ref"])
            metadata = cli._api_get(operator_api, f"repos/{full_name}", f"reading {full_name}")
            if (metadata or {}).get("default_branch") != BRANCH:
                operator_api(f"repos/{full_name}", method="PATCH", body={"default_branch": BRANCH})
                metadata = cli._api_get(operator_api, f"repos/{full_name}", f"reading {full_name}")
            if (metadata or {}).get("default_branch") != BRANCH:
                raise ReviewerError(f"{full_name} default branch did not read back as {BRANCH}")
        except ReviewerError as error:
            failures += 1
            print(f"{full_name}: {str(error)[-500:]}", file=sys.stderr)

    print(f"{'Applied' if args.apply else 'Dry run'}: {len(repositories)} archive repositories")
    for key in sorted(counts):
        print(f"  {key}: {counts[key]}")
    if failures:
        print(f"  failed: {failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
