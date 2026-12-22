#!/usr/bin/env python3
"""Count what people think of each listed extension.

    ratings.py INDEX OUT

Each extension has one discussion, titled with its id, in the category
"Extensions" (an Announcement category: only maintainers open discussions in
it). 👍 and 👎 on the discussion are the rating, comments are the reviews. A
missing discussion is opened. Talks to GitHub through `gh`; needs GH_TOKEN and
GITHUB_REPOSITORY, as GitHub Actions sets them.
"""

import json
import os
import subprocess
import sys
import time

CATEGORY = "Extensions"

FIND = """
query($owner: String!, $name: String!) {
  repository(owner: $owner, name: $name) {
    id
    discussionCategories(first: 25) { nodes { id name } }
  }
}"""

LIST = """
query($owner: String!, $name: String!, $category: ID!, $after: String) {
  repository(owner: $owner, name: $name) {
    discussions(first: 100, categoryId: $category, after: $after,
                orderBy: {field: CREATED_AT, direction: ASC}) {
      pageInfo { hasNextPage endCursor }
      nodes {
        title url
        comments { totalCount }
        reactionGroups { content reactors { totalCount } }
      }
    }
  }
}"""

OPEN = """
mutation($repo: ID!, $category: ID!, $title: String!, $body: String!) {
  createDiscussion(input: {repositoryId: $repo, categoryId: $category,
                           title: $title, body: $body}) {
    discussion { url }
  }
}"""

BODY = """Rate and review the extension `{id}`.

React to this post with 👍 or 👎 to rate it, and write a comment to review it. \
Say which version you used.

Found something harmful? Report it as the README says, not here.
"""


def graphql(query, **variables):
    body = json.dumps({"query": query, "variables": variables})
    r = subprocess.run(
        ["gh", "api", "graphql", "--input", "-"],
        input=body, capture_output=True, text=True, encoding="utf-8",
    )
    if r.returncode != 0:
        sys.exit(f"GitHub: {r.stderr.strip() or r.stdout.strip()}")
    return json.loads(r.stdout)["data"]


def listed(path):
    """The ids in an index: its first line is the signature, the rest JSON.
    The signature is not checked here; the counts are only used by the keeper,
    whose `build` does."""
    with open(path, encoding="utf-8") as f:
        f.readline()
        return [x["id"] for x in json.load(f)["extensions"]]


def counts(d):
    n = {g["content"]: g["reactors"]["totalCount"] for g in d["reactionGroups"] or []}
    return {
        "up": n.get("THUMBS_UP", 0),
        "down": n.get("THUMBS_DOWN", 0),
        "reviews": d["comments"]["totalCount"],
        "url": d["url"],
    }


def main(index, out):
    owner, name = os.environ["GITHUB_REPOSITORY"].split("/")
    ids = listed(index)
    repo = graphql(FIND, owner=owner, name=name)["repository"]
    category = next(
        (c["id"] for c in repo["discussionCategories"]["nodes"] if c["name"] == CATEGORY), None
    )
    if category is None:
        sys.exit(f"make a discussion category {CATEGORY!r} first (KEEPING.md)")

    found, after = {}, None
    while True:
        page = graphql(LIST, owner=owner, name=name, category=category, after=after)
        page = page["repository"]["discussions"]
        for d in page["nodes"]:
            # Oldest first: a later one with the same title changes nothing.
            found.setdefault(d["title"], counts(d))
        if not page["pageInfo"]["hasNextPage"]:
            break
        after = page["pageInfo"]["endCursor"]

    for i in ids:
        if i not in found:
            d = graphql(OPEN, repo=repo["id"], category=category, title=i, body=BODY.format(id=i))
            url = d["createDiscussion"]["discussion"]["url"]
            found[i] = {"up": 0, "down": 0, "reviews": 0, "url": url}
            print(f"opened {url}")
            time.sleep(2)  # GitHub limits how fast content may be created.

    ratings = {i: found[i] for i in ids}
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        json.dump({"as_of_ms": int(time.time() * 1000), "extensions": ratings}, f, indent=2)
        f.write("\n")
    print(f"counted {len(ratings)} extension(s)")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(*sys.argv[1:])
