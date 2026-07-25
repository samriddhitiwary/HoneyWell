import streamlit as st
import networkx as nx
import matplotlib.pyplot as plt
from cyversec.dashboard.api_client import APIClient

def render_relationship_graph(client: APIClient):
    st.markdown("<h1 style='color: #82a1ff;'>Relationship Graph</h1>", unsafe_allow_html=True)
    st.markdown("Analyze entity connections to source IPs, devices, and resources to detect lateral traversal or IP sharing.")
    st.divider()
    
    # 1. Selection
    entities = client.get_entities()
    if not entities:
        st.info("No entities found. Seed the database first.")
        return
        
    entity_ids = [e["entity_id"] for e in entities]
    selected_entity = st.selectbox("Select Entity to Visualize", entity_ids)
    
    # 2. Fetch relationships
    rels = client.get_entity_relationships(selected_entity)
    nodes = rels.get("nodes", [])
    edges = rels.get("edges", [])
    
    if not nodes:
        st.info("No relationships recorded yet for this entity.")
        return
        
    st.write(f"Displaying connection graph for **{selected_entity}** (Last 100 events):")
    
    # 3. Build NetworkX graph
    G = nx.Graph()
    
    node_colors = []
    labels = {}
    
    # Color mapping
    colors = {"entity": "#82a1ff", "ip": "#f44336", "resource": "#4caf50", "device": "#c792ea"}
    
    for n in nodes:
        node_id = n["id"]
        ntype = n["type"]
        G.add_node(node_id, type=ntype)
        node_colors.append(colors.get(ntype, "#ffffff"))
        labels[node_id] = node_id
        
    for e in edges:
        G.add_edge(e["source"], e["target"], label=e["label"])
        
    # 4. Render Matplotlib Graph
    fig, ax = plt.subplots(figsize=(8, 6), facecolor="#0f111a")
    ax.set_facecolor("#0f111a")
    
    # Position nodes
    pos = nx.spring_layout(G, seed=42)
    
    # Draw nodes
    nx.draw_networkx_nodes(
        G, pos, ax=ax,
        node_color=node_colors,
        node_size=800,
        edgecolors="rgba(255,255,255,0.15)"
    )
    
    # Draw edges
    nx.draw_networkx_edges(
        G, pos, ax=ax,
        edge_color="rgba(255,255,255,0.2)",
        width=1.5
    )
    
    # Draw labels
    nx.draw_networkx_labels(
        G, pos, ax=ax,
        labels=labels,
        font_color="#eceef4",
        font_size=8,
        font_family="sans-serif"
    )
    
    ax.axis("off")
    st.pyplot(fig)
    
    # Legend
    st.markdown(
        """
        <div style="display: flex; gap: 20px; justify-content: center; margin-top: 15px;">
            <div style="display: flex; align-items: center; gap: 8px;">
                <div style="width: 15px; height: 15px; background: #82a1ff; border-radius: 50%;"></div>
                <span>Entity Node</span>
            </div>
            <div style="display: flex; align-items: center; gap: 8px;">
                <div style="width: 15px; height: 15px; background: #f44336; border-radius: 50%;"></div>
                <span>Source IP Node</span>
            </div>
            <div style="display: flex; align-items: center; gap: 8px;">
                <div style="width: 15px; height: 15px; background: #c792ea; border-radius: 50%;"></div>
                <span>Device Node</span>
            </div>
            <div style="display: flex; align-items: center; gap: 8px;">
                <div style="width: 15px; height: 15px; background: #4caf50; border-radius: 50%;"></div>
                <span>Resource Node</span>
            </div>
        </div>
        """,
        unsafe_allow_html=True
    )
