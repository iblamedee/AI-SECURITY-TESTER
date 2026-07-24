from neo4j import GraphDatabase
from sentinel_os.config import settings
from typing import List, Dict, Any

class KnowledgeGraphManager:
    def __init__(self):
        self.driver = GraphDatabase.driver(
            settings.NEO4J_URI,
            auth=(settings.NEO4J_USER, settings.NEO4J_PASSWORD)
        )

    def close(self):
        self.driver.close()

    def add_finding_triple(self, scan_id: str, source: str, relation: str, target: str, severity: str):
        query = """
        MERGE (s:Asset {id: $source})
        MERGE (t:Asset {id: $target})
        MERGE (s)-[r:HAS_RELATION {type: $relation, scan_id: $scan_id, severity: $severity}]->(t)
        """
        with self.driver.session() as session:
            session.run(query, source=source, target=target, relation=relation, scan_id=scan_id, severity=severity)

    def find_choke_points(self, scan_id: str) -> List[Dict[str, Any]]:
        # Cypher query calculating degree centrality to identify critical choke point nodes
        query = """
        MATCH (a:Asset)-[r:HAS_RELATION {scan_id: $scan_id}]->(b:Asset)
        WITH b, count(a) as incoming_paths
        WHERE incoming_paths > 1
        RETURN b.id as choke_point_node, incoming_paths
        ORDER BY incoming_paths DESC
        """
        with self.driver.session() as session:
            result = session.run(query, scan_id=scan_id)
            return [record.data() for record in result]

graph_db = KnowledgeGraphManager()