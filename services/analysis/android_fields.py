"""Bounded field summaries, with no identity rules or assumed heap taint.

Static provider constants require exactly one observed write in the declaring
class initializer. Lifecycle correlation requires the same AsyncTask field on
`this`, canonical callbacks, an execute call, and an actual collection result
assignment. It does not assert that a helper returns private data or that the
field's value is transmitted.
"""


def resolve_static_providers(nodes):
    # Truncated sites could hide a second writer; do not resolve any field then.
    if any("register_site_limit" in row["tags"] for row in nodes.values()):
        return True
    writes: dict[str, list] = {}
    for identity, row in nodes.items():
        for site in row["sites"]:
            if site.get("tag") == "static_field_write":
                writes.setdefault(site["field"], []).append((identity, site))
                if len(writes) > 50000:
                    return True
    constants = {}
    for field, entries in writes.items():
        if len(entries) != 1:
            continue
        identity, write = entries[0]
        owner = field.split("->", 1)[0]
        if identity != owner + "<clinit>()V":
            continue
        value = write.get("value") or {}
        if value.get("provider"):
            constants[field] = {"method": nodes[identity]["location"], **write}
    for row in nodes.values():
        for site in list(row["sites"]):
            if site.get("tag") != "query_static_field" or site["field"] not in constants:
                continue
            source = constants[site["field"]]
            tag = "query_" + source["value"]["provider"]
            row["tags"] = sorted(set(row["tags"]) | {tag})
            resolved = {**site, "tag": tag, "initializer": source}
            if resolved not in row["sites"]:
                row["sites"].append(resolved)
    return False


def lifecycle_contexts(nodes, callbacks, callers, path, inherits):
    from services.analysis.android_paths import key

    contexts: dict[str, list] = {}
    limited = False
    if any("register_site_limit" in row["tags"] for row in nodes.values()):
        return contexts, True
    writers: dict[str, list[str]] = {}
    for identity, row in nodes.items():
        if identity.startswith(row["owner"] + "<init>("):
            continue  # Construction precedes onPreExecute.
        for site in row["sites"]:
            if site.get("tag") == "instance_field_write":
                writers.setdefault(site["field"], []).append(identity)
    for owner, entries in callbacks.items():
        pre = owner + "onPreExecute()V"
        background = owner + "doInBackground([Ljava/lang/Object;)Ljava/lang/Object;"
        if pre not in entries or background not in entries:
            continue
        if not inherits(owner, "Landroid/os/AsyncTask;"):
            continue
        activation = [(c, e) for c, e in callers.get(pre, []) if e == "AsyncTask.execute callback"]
        if not activation:
            continue
        # Follow only same-owner declared calls from the canonical bridge. An
        # unrelated overload, even with the same name, never becomes a callback.
        readers, pending = [], [background]
        seen: set[str] = set()
        while pending and len(seen) < 32:
            identity = pending.pop()
            if identity in seen:
                continue
            seen.add(identity)
            readers.append(identity)
            pending.extend(
                c
                for c in nodes[identity]["calls"]
                if c in nodes and nodes[c]["owner"] == owner and c not in seen
            )
        limited = limited or bool(pending)
        for write in nodes[pre]["sites"]:
            if write.get("tag") != "this_field_result_write" or not write["field"].startswith(owner + "->"):
                continue
            if writers.get(write["field"]) != [pre]:
                continue  # Competing/overwriting writes invalidate this summary.
            source = key(write["source"]["call_result"])
            row = nodes.get(source, {})
            if "cursor_read" not in row.get("tags", []) or not any(
                t.startswith("query_") and t != "query_static_field" for t in row.get("tags", [])
            ):
                continue
            for reader in readers:
                reads = [
                    s
                    for s in nodes[reader]["sites"]
                    if s.get("tag") == "this_field_read" and s["field"] == write["field"]
                ]
                network = path(reader)
                if not reads or not network:
                    continue
                contexts.setdefault(source, []).append(
                    {
                        "collection_method": row["location"],
                        "relationship": "collection helper result assigned to this-field in onPreExecute; same field read in scheduled background network context; returned content and transmitted arguments unresolved",
                        "field": write["field"],
                        "write": {"method": nodes[pre]["location"], **write},
                        "reads": [{"method": nodes[reader]["location"], **r} for r in reads[:3]],
                        "activation": [
                            {"method": nodes[c]["location"], "edge": e} for c, e in activation[:3]
                        ],
                        "network_path": network,
                    }
                )
                break
    return contexts, limited
