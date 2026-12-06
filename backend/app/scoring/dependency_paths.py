# dependency_paths.py: answers "HOW did this package get into my project?"
# We walk the dependency tree from the project outward, like tracing which door
# a visitor entered through. The shortest route is the one we report.
from collections import deque

from app.config import ROOT_NODE_NAME


def find_shortest_chains(tree: dict[str, list[str]]) -> dict[str, list[str]]:
    """For every package, find the shortest chain from a direct dependency to it.

    Takes: the tree from Step 1 ({"(project)": ["express@4.17.1"], "express@4.17.1": ["debug@2.6.9"], ...}).
    Returns: {"express@4.17.1": ["express@4.17.1"],
              "debug@2.6.9": ["express@4.17.1", "debug@2.6.9"], ...}
    A chain of length 1 means the project asked for the package itself.
    """
    chains: dict[str, list[str]] = {}
    queue: deque[str] = deque()

    for direct_key in tree.get(ROOT_NODE_NAME, []):
        chains[direct_key] = [direct_key]
        queue.append(direct_key)

    while queue:
        parent_key = queue.popleft()
        for child_key in tree.get(parent_key, []):
            if child_key not in chains:  # first visit = shortest route
                chains[child_key] = [*chains[parent_key], child_key]
                queue.append(child_key)
    return chains


def count_dependents(tree: dict[str, list[str]]) -> dict[str, int]:
    """Count how many OTHER packages need each package.

    A package needed by many others is widely used, so fixing it helps in many places.
    Example: if both express and body-parser need debug, count_dependents()["debug@2.6.9"] == 2.
    """
    dependents: dict[str, int] = {}
    for parent_key, child_keys in tree.items():
        if parent_key == ROOT_NODE_NAME:
            continue
        for child_key in child_keys:
            dependents[child_key] = dependents.get(child_key, 0) + 1
    return dependents
