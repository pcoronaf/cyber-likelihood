"""
05_visualize_graph.py
=====================
Visualize the unified knowledge graph (Artifact A1) produced by 04_graph.py.

The full graph (~11k nodes, ~19k edges) is too dense to render all at once.
This script offers four focused views — each showing a meaningful slice:

  Mode 1 — ATT&CK + D3FEND layer  (attack patterns, malware, defensive tech)
            Interactive HTML via PyVis. Open in a browser.

  Mode 2 — Ego-graph of one node   (N-hop neighbourhood of any node)
            Interactive HTML via PyVis. Good for drilling into one CVE or
            one attack pattern and seeing what connects to it.

  Mode 3 — Type-level overview     (one node per node type, edges = relation types)
            Static PNG + GEXF export. Shows the schema, not the data.

  Mode 4 — Full graph GEXF export  (for Gephi / Cytoscape)
            Load in Gephi: File > Open > unified_graph.gexf
            Recommended layout in Gephi: ForceAtlas2, coloured by node type.

Usage
-----
  python 05_visualize_graph.py --mode 1
  python 05_visualize_graph.py --mode 2 --node "Log4Shell"
  python 05_visualize_graph.py --mode 2 --node "Phishing" --hops 2
  python 05_visualize_graph.py --mode 3
  python 05_visualize_graph.py --mode 4

Outputs land in ./output/viz/
"""

import pickle, os, argparse, sys
import networkx as nx
from datetime import datetime


GRAPH_PKL  = "./output/unified_graph.pkl"
OUTPUT_DIR = "./output/viz"
os.makedirs(OUTPUT_DIR, exist_ok=True)

# ── Colour palette per node type ──────────────────────────────────────────────
NODE_COLOURS = {
    "AttackPattern":      "#E74C3C",   # red
    "Malware":            "#C0392B",   # dark red
    "Tool":               "#E67E22",   # orange
    "IntrusionSet":       "#8E44AD",   # purple
    "Campaign":           "#9B59B6",   # light purple
    "CourseOfAction":     "#27AE60",   # green
    "DefensiveTechnique": "#2ECC71",   # light green
    "Vulnerability":      "#F39C12",   # amber
    "Observable":         "#F1C40F",   # yellow
    "Incident":           "#95A5A6",   # grey
    "ThreatActor":        "#1ABC9C",   # teal
    "Unknown":            "#BDC3C7",
}

NODE_SIZES = {
    "AttackPattern": 20, "Malware": 18, "Tool": 15,
    "IntrusionSet": 22, "Campaign": 16, "CourseOfAction": 14,
    "DefensiveTechnique": 18, "Vulnerability": 25,
    "Observable": 20, "Incident": 8, "ThreatActor": 18,
}


def load_graph():
    print(f"Loading graph from {GRAPH_PKL}...")
    with open(GRAPH_PKL, "rb") as f:
        G = pickle.load(f)
    print(f"  {G.number_of_nodes():,} nodes  {G.number_of_edges():,} edges")
    return G


# ══════════════════════════════════════════════════════════════════════════════
# MODE 1 — ATT&CK + D3FEND interactive HTML
# ══════════════════════════════════════════════════════════════════════════════
def mode1_attack_d3fend(G):
    from pyvis.network import Network

    KEEP_TYPES = {"AttackPattern", "Malware", "Tool", "IntrusionSet",
                  "Campaign", "CourseOfAction", "DefensiveTechnique",
                  "Vulnerability", "Observable"}

    sub_nodes = [n for n, d in G.nodes(data=True) if d.get("type") in KEEP_TYPES]
    SG = G.subgraph(sub_nodes).copy()

    # Simplify: convert MultiDiGraph to DiGraph (merge parallel edges)
    DG = nx.DiGraph()
    for n, d in SG.nodes(data=True):
        DG.add_node(n, **d)
    for u, v, d in SG.edges(data=True):
        if not DG.has_edge(u, v):
            DG.add_edge(u, v, relation=d.get("relation", ""))

    print(f"Mode 1 — ATT&CK+D3FEND subgraph: {DG.number_of_nodes():,} nodes  "
          f"{DG.number_of_edges():,} edges")

    net = Network(height="820px", width="100%", directed=True,
                  bgcolor="#1a1a2e", font_color="white",
                  notebook=False)
    net.barnes_hut(gravity=-8000, central_gravity=0.3,
                   spring_length=150, spring_strength=0.05)

    for node_id, data in DG.nodes(data=True):
        ntype = data.get("type", "Unknown")
        label = data.get("name", str(node_id))[:40]
        title = (f"<b>{label}</b><br>"
                 f"Type: {ntype}<br>"
                 f"ATT&CK: {data.get('attack_id','')}<br>"
                 f"Tactic: {data.get('tactic','')}")
        net.add_node(str(node_id),
                     label=label,
                     title=title,
                     color=NODE_COLOURS.get(ntype, "#BDC3C7"),
                     size=NODE_SIZES.get(ntype, 12))

    for u, v, data in DG.edges(data=True):
        rel = data.get("relation", "")
        net.add_edge(str(u), str(v), title=rel, width=1.5,
                     color="#444466", arrows="to")

    out = f"{OUTPUT_DIR}/graph_attack_d3fend.html"
    net.save_graph(out)
    print(f"  Saved → {out}")
    print("  Open this file in your browser (Chrome/Firefox recommended).")
    return out


# ══════════════════════════════════════════════════════════════════════════════
# MODE 2 — Ego-graph: N-hop neighbourhood of a named node
# ══════════════════════════════════════════════════════════════════════════════
def mode2_ego(G, query: str, hops: int = 2):
    from pyvis.network import Network

    # Find node by name (case-insensitive substring match)
    query_lower = query.lower()
    matches = [(n, d) for n, d in G.nodes(data=True)
               if query_lower in str(d.get("name", "")).lower()
               or query_lower in str(d.get("attack_id", "")).lower()
               or query_lower in str(d.get("cve_id", "")).lower()]

    if not matches:
        print(f"No node found matching '{query}'")
        print("Available attack patterns (sample):")
        for n, d in list(G.nodes(data=True))[:20]:
            if d.get("type") == "AttackPattern":
                print(f"  {d.get('name','')}  ({d.get('attack_id','')})")
        return

    seed_node, seed_data = matches[0]
    print(f"Seed node: {seed_data.get('name', seed_node)}  "
          f"[{seed_data.get('type','')}]")
    if len(matches) > 1:
        print(f"  (also matched: {[d.get('name','') for _,d in matches[1:5]]})")

    # Ego-graph in undirected view for reachability, then filter
    UG = G.to_undirected()
    ego_nodes = set([seed_node])
    frontier  = set([seed_node])
    for hop in range(hops):
        next_frontier = set()
        for n in frontier:
            next_frontier.update(UG.neighbors(n))
        # Skip Incident nodes after hop 0 (too many, overwhelm the view)
        if hop >= 1:
            next_frontier = {n for n in next_frontier
                             if G.nodes[n].get("type") != "Incident"}
        ego_nodes |= next_frontier
        frontier   = next_frontier - ego_nodes

    SG = G.subgraph(ego_nodes).copy()
    DG = nx.DiGraph()
    for n, d in SG.nodes(data=True): DG.add_node(n, **d)
    for u, v, d in SG.edges(data=True):
        if not DG.has_edge(u, v): DG.add_edge(u, v, relation=d.get("relation",""))

    print(f"Ego-graph ({hops} hops, Incidents excluded after hop 1): "
          f"{DG.number_of_nodes()} nodes  {DG.number_of_edges()} edges")

    net = Network(height="820px", width="100%", directed=True,
                  bgcolor="#1a1a2e", font_color="white", notebook=False)
    net.barnes_hut(gravity=-6000, central_gravity=0.5,
                   spring_length=120, spring_strength=0.08)

    for node_id, data in DG.nodes(data=True):
        ntype = data.get("type", "Unknown")
        label = data.get("name", str(node_id))[:35]
        is_seed = (node_id == seed_node)
        desc = (data.get("desc","") or data.get("summary",""))[:200]
        title = (f"<b>{label}</b><br>Type: {ntype}<br>"
                 f"ATT&CK: {data.get('attack_id','')}<br>"
                 f"{desc}")
        net.add_node(str(node_id),
                     label=label, title=title,
                     color="#FFD700" if is_seed else NODE_COLOURS.get(ntype,"#BDC3C7"),
                     size=35 if is_seed else NODE_SIZES.get(ntype, 12),
                     borderWidth=4 if is_seed else 1)

    for u, v, data in DG.edges(data=True):
        rel = data.get("relation", "")
        net.add_edge(str(u), str(v), title=rel, label=rel,
                     width=2, color="#6688AA", arrows="to")

    safe_query = query.replace(" ","_").replace("/","_")
    out = f"{OUTPUT_DIR}/graph_ego_{safe_query}_{hops}hop.html"
    net.save_graph(out)
    print(f"  Saved → {out}")
    return out


# ══════════════════════════════════════════════════════════════════════════════
# MODE 3 — Schema overview (type-level summary) — PNG + GEXF
# ══════════════════════════════════════════════════════════════════════════════
def mode3_schema(G):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import matplotlib.patches as mpatches

    # Build type-level multigraph
    type_edges = {}
    for u, v, d in G.edges(data=True):
        t_u = G.nodes[u].get("type", "?")
        t_v = G.nodes[v].get("type", "?")
        rel = d.get("relation", "?")
        key = (t_u, t_v, rel)
        type_edges[key] = type_edges.get(key, 0) + 1

    type_counts = {}
    for _, d in G.nodes(data=True):
        t = d.get("type","?"); type_counts[t] = type_counts.get(t,0)+1

    # Build schema DiGraph
    SG = nx.DiGraph()
    for t, c in type_counts.items():
        SG.add_node(t, count=c)
    for (t_u, t_v, rel), cnt in type_edges.items():
        if SG.has_edge(t_u, t_v):
            SG[t_u][t_v]["labels"].append(f"{rel}({cnt})")
        else:
            SG.add_edge(t_u, t_v, labels=[f"{rel}({cnt})"])

    fig, ax = plt.subplots(1, 1, figsize=(18, 12), facecolor="#1a1a2e")
    ax.set_facecolor("#1a1a2e")

    pos = nx.spring_layout(SG, seed=42, k=2.5)

    colors  = [NODE_COLOURS.get(n, "#BDC3C7") for n in SG.nodes()]
    sizes   = [max(800, type_counts.get(n,1) * 0.5) for n in SG.nodes()]

    nx.draw_networkx_nodes(SG, pos, node_color=colors,
                           node_size=sizes, alpha=0.9, ax=ax)
    nx.draw_networkx_labels(SG, pos,
                            labels={n: f"{n}\n({type_counts.get(n,0):,})"
                                    for n in SG.nodes()},
                            font_size=8, font_color="white", ax=ax)
    nx.draw_networkx_edges(SG, pos, edge_color="#445566",
                           arrows=True, arrowsize=15,
                           connectionstyle="arc3,rad=0.1",
                           width=1.5, ax=ax)
    edge_labels = {(u,v): " / ".join(d["labels"][:2])
                   for u,v,d in SG.edges(data=True)}
    nx.draw_networkx_edge_labels(SG, pos, edge_labels=edge_labels,
                                 font_size=6, font_color="#AABBCC", ax=ax)

    legend = [mpatches.Patch(color=c, label=t)
              for t, c in NODE_COLOURS.items() if t in type_counts]
    ax.legend(handles=legend, loc="upper left", fancybox=True,
              framealpha=0.3, fontsize=8,
              labelcolor="white", facecolor="#1a1a2e")
    ax.set_title("Unified Knowledge Graph — Schema Overview\n"
                 "(node size ∝ count, edges show relation types)",
                 color="white", fontsize=14, pad=20)
    ax.axis("off")

    out_png = f"{OUTPUT_DIR}/graph_schema.png"
    plt.savefig(out_png, dpi=150, bbox_inches="tight",
                facecolor="#1a1a2e")
    plt.close()
    print(f"  Saved schema PNG → {out_png}")

    # Also GEXF of schema
    out_gexf = f"{OUTPUT_DIR}/graph_schema.gexf"
    # GEXF needs simple attributes
    SG2 = nx.DiGraph()
    for n in SG.nodes():
        SG2.add_node(n, count=int(type_counts.get(n,0)),
                     color=NODE_COLOURS.get(n,"#BDC3C7"))
    for u,v,d in SG.edges(data=True):
        SG2.add_edge(u, v, label=" | ".join(d["labels"][:3]))
    nx.write_gexf(SG2, out_gexf)
    print(f"  Saved schema GEXF → {out_gexf}")
    return out_png


# ══════════════════════════════════════════════════════════════════════════════
# MODE 4 — Full graph GEXF export for Gephi / Cytoscape
# ══════════════════════════════════════════════════════════════════════════════
def mode4_full_gexf(G):
    # GEXF requires string/numeric node attributes only
    # Convert MultiDiGraph to DiGraph first (GEXF doesn't support multigraph)
    DG = nx.DiGraph()
    for n, d in G.nodes(data=True):
        attrs = {k: str(v)[:200] for k, v in d.items()}
        attrs["color"] = NODE_COLOURS.get(d.get("type",""), "#BDC3C7")
        DG.add_node(str(n), **attrs)
    for u, v, d in G.edges(data=True):
        rel = d.get("relation", "related")
        if not DG.has_edge(str(u), str(v)):
            DG.add_edge(str(u), str(v), relation=rel)

    # Exclude Incident nodes by default (8k nodes make Gephi slow)
    DG_no_inc = nx.DiGraph()
    for n, d in DG.nodes(data=True):
        if d.get("type") != "Incident":
            DG_no_inc.add_node(n, **d)
    for u, v, d in DG.edges(data=True):
        if u in DG_no_inc and v in DG_no_inc:
            DG_no_inc.add_edge(u, v, **d)

    out_full = f"{OUTPUT_DIR}/graph_full_no_incidents.gexf"
    nx.write_gexf(DG_no_inc, out_full)
    print(f"  Saved → {out_full}  "
          f"({DG_no_inc.number_of_nodes():,} nodes, "
          f"{DG_no_inc.number_of_edges():,} edges)")
    print("  Open in Gephi: File > Open > graph_full_no_incidents.gexf")
    print("  Recommended layout: ForceAtlas2")
    print("  Colour nodes by: type attribute")
    print()

    # Also a full version including incidents (for completeness)
    out_all = f"{OUTPUT_DIR}/graph_full_all_nodes.gexf"
    nx.write_gexf(DG, out_all)
    print(f"  Saved → {out_all}  "
          f"({DG.number_of_nodes():,} nodes, "
          f"{DG.number_of_edges():,} edges, including Incidents)")
    return out_full


# ══════════════════════════════════════════════════════════════════════════════
# MAIN
# ══════════════════════════════════════════════════════════════════════════════
if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Visualize the unified knowledge graph (Artifact A1)"
    )
    parser.add_argument(
        "--mode", type=int, default=1, choices=[1, 2, 3, 4],
        help=("1=ATT&CK+D3FEND interactive HTML  "
              "2=Ego-graph of one node  "
              "3=Schema overview PNG+GEXF  "
              "4=Full GEXF for Gephi")
    )
    parser.add_argument(
        "--node", type=str, default="Log4Shell",
        help="Node name/ID to centre on (mode 2 only)"
    )
    parser.add_argument(
        "--hops", type=int, default=2,
        help="Neighbourhood hops for ego-graph (mode 2, default 2)"
    )
    parser.add_argument(
        "--graph", type=str, default=GRAPH_PKL,
        help=f"Path to unified_graph.pkl (default: {GRAPH_PKL})"
    )
    args = parser.parse_args()

    G = load_graph()
    print(f" {datetime.now()}")

    if args.mode == 1:
        print("Mode 1 — ATT&CK + D3FEND interactive HTML")
        print("-" * 50)
        mode1_attack_d3fend(G)

    elif args.mode == 2:
        print(f"Mode 2 — Ego-graph of '{args.node}' ({args.hops} hops)")
        print("-" * 50)
        mode2_ego(G, args.node, args.hops)

    elif args.mode == 3:
        print("Mode 3 — Schema overview")
        print("-" * 50)
        mode3_schema(G)

    elif args.mode == 4:
        print("Mode 4 — Full GEXF export for Gephi")
        print("-" * 50)
        mode4_full_gexf(G)

    print("\nDone. Outputs in ./output/viz/")
