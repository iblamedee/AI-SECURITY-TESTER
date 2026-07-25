from neo4j import GraphDatabase
from sentinel_os.config import settings
from typing import List, Dict, Any

class KnowledgeGraphManager:
    def __init__(self):
        self._in_memory_triples: List[Dict[str, Any]] = []
        try:
            self.driver = GraphDatabase.driver(
                settings.NEO4J_URI,
                auth=(settings.NEO4J_USER, settings.NEO4J_PASSWORD)
            )
        except Exception:
            self.driver = None

    def close(self):
        if self.driver:
            try:
                self.driver.close()
            except Exception:
                pass

    def add_finding_triple(self, scan_id: str, source: str, relation: str, target: str, severity: str):
        # Store in-memory triple
        triple = {
            "scan_id": scan_id,
            "source": source,
            "relation": relation,
            "target": target,
            "severity": severity
        }
        self._in_memory_triples.append(triple)

        # Attempt Neo4j persistence if service is reachable
        if self.driver:
            try:
                query = """
                MERGE (s:Asset {id: $source})
                MERGE (t:Asset {id: $target})
                MERGE (s)-[r:HAS_RELATION {type: $relation, scan_id: $scan_id, severity: $severity}]->(t)
                """
                with self.driver.session() as session:
                    session.run(query, source=source, target=target, relation=relation, scan_id=scan_id, severity=severity)
            except Exception:
                pass  # Gracefully fall back to in-memory graph storage

    def find_choke_points(self, scan_id: str) -> List[Dict[str, Any]]:
        # Attempt Neo4j query first
        if self.driver:
            try:
                query = """
                MATCH (a:Asset)-[r:HAS_RELATION {scan_id: $scan_id}]->(b:Asset)
                WITH b, count(a) as incoming_paths
                WHERE incoming_paths > 1
                RETURN b.id as choke_point_node, incoming_paths
                ORDER BY incoming_paths DESC
                """
                with self.driver.session() as session:
                    result = session.run(query, scan_id=scan_id)
                    data = [record.data() for record in result]
                    if data:
                        return data
            except Exception:
                pass

        # In-Memory Choke Point Calculation Fallback
        target_counts: Dict[str, int] = {}
        for t in self._in_memory_triples:
            if t["scan_id"] == scan_id:
                target = t["target"]
                target_counts[target] = target_counts.get(target, 0) + 1

        choke_points = [
            {"choke_point_node": node, "incoming_paths": count}
            for node, count in target_counts.items()
            if count >= 1
        ]
        choke_points.sort(key=lambda x: x["incoming_paths"], reverse=True)
        return choke_points

graph_db = KnowledgeGraphManager()