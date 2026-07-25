import networkx as nx
import pandas as pd
from typing import Dict, Any

def extract_graph_features(
    df: pd.DataFrame,
    entity_profiles: Dict[str, Any],
    update_event_ids=None,
) -> pd.DataFrame:
    """Compute graph features from the graph state that precedes each event."""
    df = df.copy()
    G = nx.Graph()

    for entity_id, profile in entity_profiles.items():
        allowed_types = {
            resource.get("type", "unknown")
            for resource in profile.get("allowed_resources", [])
        }
        G.add_node(
            entity_id,
            type="entity",
            entity_type=profile.get("entity_type", "unknown"),
            baseline_source=profile.get("profile_source", "entity"),
            allowed_resource_types=allowed_types,
        )
        allowed_res = profile.get("allowed_resources", [])
        for res in allowed_res:
            res_name = res["name"]
            G.add_node(res_name, type="resource", resource_type=res.get("type", "unknown"))
            G.add_edge(entity_id, res_name)

    allowed_updates = set(update_event_ids) if update_event_ids is not None else set()
    ordered = df.sort_values(["timestamp", "event_id"], kind="stable")
    results = {}
    for index, row in ordered.iterrows():
        entity = row["entity_id"]
        resource = row["resource_accessed"]
        is_new_edge = float(not G.has_edge(entity, resource))
        if is_new_edge and G.has_node(entity):
            node = G.nodes[entity]
            if (
                node.get("baseline_source") in {"observed_peer", "observed_global"}
                and row.get("resource_type") in node.get("allowed_resource_types", set())
            ):
                is_new_edge = 0.0
        ent_deg = G.degree(entity) if G.has_node(entity) else 0
        res_deg = G.degree(resource) if G.has_node(resource) else 0
        results[index] = (is_new_edge, float(ent_deg), float(res_deg))

        # Mutate only after features are recorded, and only for explicitly trusted events.
        if row["event_id"] in allowed_updates:
            G.add_node(entity, type="entity", entity_type=row.get("entity_type", "unknown"))
            G.add_node(resource, type="resource", resource_type=row.get("resource_type", "unknown"))
            G.add_edge(entity, resource)

    df["graph_new_edge_flag"] = [results[i][0] for i in df.index]
    df["graph_entity_degree"] = [results[i][1] for i in df.index]
    df["graph_resource_degree"] = [results[i][2] for i in df.index]
    return df
