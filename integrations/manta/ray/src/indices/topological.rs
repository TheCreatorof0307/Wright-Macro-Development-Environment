use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Default)]
pub struct TopologicalIndex {
    nodes: HashMap<String, TopoNode>,
    edges: HashMap<String, TopoEdge>,
    adjacency: HashMap<String, HashSet<String>>,
    reverse_adjacency: HashMap<String, HashSet<String>>,
}

#[derive(Debug, Clone)]
pub struct TopoNode {
    pub id: String,
    pub weight: f32,
    pub metadata: HashMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct TopoEdge {
    pub from: String,
    pub to: String,
    pub weight: f32,
    pub relation: String,
}

impl TopologicalIndex {
    pub fn new() -> Self {
        Self {
            nodes: HashMap::new(),
            edges: HashMap::new(),
            adjacency: HashMap::new(),
            reverse_adjacency: HashMap::new(),
        }
    }

    pub fn add_node(&mut self, node_id: String, weight: f32) {
        let node = TopoNode {
            id: node_id.clone(),
            weight,
            metadata: HashMap::new(),
        };
        self.nodes.insert(node_id.clone(), node);
        self.adjacency
            .entry(node_id.clone())
            .or_insert_with(HashSet::new);
        self.reverse_adjacency
            .entry(node_id)
            .or_insert_with(HashSet::new);
    }

    pub fn add_edge(&mut self, from: String, to: String, weight: f32, relation: String) {
        if !self.nodes.contains_key(&from) {
            self.add_node(from.clone(), 1.0);
        }
        if !self.nodes.contains_key(&to) {
            self.add_node(to.clone(), 1.0);
        }

        let edge_id = format!("{}->{}", from, to);
        let edge = TopoEdge {
            from: from.clone(),
            to: to.clone(),
            weight,
            relation: relation.clone(),
        };
        self.edges.insert(edge_id, edge);

        self.adjacency
            .entry(from.clone())
            .or_default()
            .insert(to.clone());
        self.reverse_adjacency.entry(to).or_default().insert(from);
    }

    pub fn remove_node(&mut self, node_id: &str) {
        self.nodes.remove(node_id);

        if let Some(outgoing) = self.adjacency.remove(node_id) {
            for target in outgoing {
                if let Some(set) = self.reverse_adjacency.get_mut(&target) {
                    set.remove(node_id);
                }
                let edge_id = format!("{}->{}", node_id, target);
                self.edges.remove(&edge_id);
            }
        }

        if let Some(incoming) = self.reverse_adjacency.remove(node_id) {
            for source in incoming {
                if let Some(set) = self.adjacency.get_mut(&source) {
                    set.remove(node_id);
                }
                let edge_id = format!("{}->{}", source, node_id);
                self.edges.remove(&edge_id);
            }
        }
    }

    pub fn find_path(&self, start: &str, end: &str, max_depth: usize) -> Option<Vec<String>> {
        if !self.nodes.contains_key(start) || !self.nodes.contains_key(end) {
            return None;
        }

        if start == end {
            return Some(vec![start.to_string()]);
        }

        let mut visited = HashSet::new();
        let mut queue: Vec<(String, Vec<String>)> =
            vec![(start.to_string(), vec![start.to_string()])];
        visited.insert(start.to_string());

        while let Some((current, path)) = queue.pop() {
            if path.len() > max_depth {
                continue;
            }

            if let Some(neighbors) = self.adjacency.get(&current) {
                for neighbor in neighbors {
                    if neighbor == end {
                        let mut final_path = path.clone();
                        final_path.push(neighbor.clone());
                        return Some(final_path);
                    }

                    if !visited.contains(neighbor) {
                        visited.insert(neighbor.clone());
                        let mut new_path = path.clone();
                        new_path.push(neighbor.clone());
                        queue.push((neighbor.clone(), new_path));
                    }
                }
            }
        }

        None
    }

    pub fn find_all_paths(&self, start: &str, end: &str, max_depth: usize) -> Vec<Vec<String>> {
        let mut paths = Vec::new();
        self._find_all_paths_internal(
            start,
            end,
            max_depth,
            &mut Vec::new(),
            &mut HashSet::new(),
            &mut paths,
        );
        paths
    }

    fn _find_all_paths_internal(
        &self,
        current: &str,
        end: &str,
        max_depth: usize,
        path: &mut Vec<String>,
        visited: &mut HashSet<String>,
        all_paths: &mut Vec<Vec<String>>,
    ) {
        if path.len() > max_depth {
            return;
        }

        path.push(current.to_string());

        if current == end {
            all_paths.push(path.clone());
        } else {
            visited.insert(current.to_string());

            if let Some(neighbors) = self.adjacency.get(current) {
                for neighbor in neighbors {
                    if !visited.contains(neighbor) {
                        self._find_all_paths_internal(
                            neighbor, end, max_depth, path, visited, all_paths,
                        );
                    }
                }
            }

            visited.remove(current);
        }

        path.pop();
    }

    pub fn get_neighbors(&self, node_id: &str) -> Vec<(String, f32)> {
        self.adjacency
            .get(node_id)
            .map(|neighbors| {
                neighbors
                    .iter()
                    .map(|n| {
                        let weight = self
                            .edges
                            .get(&format!("{}->{}", node_id, n))
                            .map(|e| e.weight)
                            .unwrap_or(1.0);
                        (n.clone(), weight)
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn get_centrality(&self, node_id: &str) -> f32 {
        let out_degree = self.adjacency.get(node_id).map(|s| s.len()).unwrap_or(0) as f32;
        let in_degree = self
            .reverse_adjacency
            .get(node_id)
            .map(|s| s.len())
            .unwrap_or(0) as f32;
        let total_degree = out_degree + in_degree;

        let edge_weights: f32 = self
            .adjacency
            .get(node_id)
            .map(|neighbors| {
                neighbors
                    .iter()
                    .map(|n| {
                        self.edges
                            .get(&format!("{}->{}", node_id, n))
                            .map(|e| e.weight)
                            .unwrap_or(1.0)
                    })
                    .sum::<f32>()
            })
            .unwrap_or(0.0);

        (total_degree + edge_weights) / 2.0
    }

    pub fn get_subgraph(&self, center: &str, radius: usize) -> HashSet<String> {
        let mut visited = HashSet::new();
        let mut queue: Vec<(String, usize)> = vec![(center.to_string(), 0)];
        visited.insert(center.to_string());

        while let Some((node, depth)) = queue.pop() {
            if depth >= radius {
                continue;
            }

            if let Some(neighbors) = self.adjacency.get(&node) {
                for neighbor in neighbors {
                    if !visited.contains(neighbor) {
                        visited.insert(neighbor.clone());
                        queue.push((neighbor.clone(), depth + 1));
                    }
                }
            }

            if let Some(predecessors) = self.reverse_adjacency.get(&node) {
                for pred in predecessors {
                    if !visited.contains(pred) {
                        visited.insert(pred.clone());
                        queue.push((pred.clone(), depth + 1));
                    }
                }
            }
        }

        visited
    }

    pub fn graph_similarity(&self, nodes_a: &[String], nodes_b: &[String]) -> f32 {
        let set_a: HashSet<_> = nodes_a.iter().cloned().collect();
        let set_b: HashSet<_> = nodes_b.iter().cloned().collect();

        let intersection = set_a.intersection(&set_b).count() as f32;
        let union = set_a.union(&set_b).count() as f32;

        if union == 0.0 {
            return 0.0;
        }

        intersection / union
    }

    pub fn search_by_pattern(&self, pattern: &[String]) -> Vec<String> {
        let mut results = Vec::new();

        if pattern.is_empty() {
            return results;
        }

        for node in self.nodes.keys() {
            let neighbors = self.get_neighbors(node);

            let neighbor_ids: Vec<String> = neighbors.iter().map(|(id, _)| id.clone()).collect();

            for i in 0..pattern.len() {
                let pattern_node = &pattern[i];
                if node.contains(pattern_node) || pattern_node.is_empty() {
                    if i + 1 < pattern.len() {
                        let next_pattern = &pattern[i + 1];
                        if neighbor_ids.iter().any(|n| n.contains(next_pattern)) {
                            results.push(node.clone());
                            break;
                        }
                    } else {
                        results.push(node.clone());
                        break;
                    }
                }
            }
        }

        results
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }

    pub fn clear(&mut self) {
        self.nodes.clear();
        self.edges.clear();
        self.adjacency.clear();
        self.reverse_adjacency.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_basic_graph() {
        let mut topo = TopologicalIndex::new();

        topo.add_node("A".to_string(), 1.0);
        topo.add_node("B".to_string(), 1.0);
        topo.add_node("C".to_string(), 1.0);

        topo.add_edge("A".to_string(), "B".to_string(), 1.0, "knows".to_string());
        topo.add_edge("B".to_string(), "C".to_string(), 1.0, "knows".to_string());

        let path = topo.find_path("A", "C", 3);
        assert!(path.is_some());
        assert_eq!(path.unwrap().len(), 3);
    }

    #[test]
    fn test_centrality() {
        let mut topo = TopologicalIndex::new();

        topo.add_edge("A".to_string(), "B".to_string(), 1.0, "link".to_string());
        topo.add_edge("A".to_string(), "C".to_string(), 1.0, "link".to_string());
        topo.add_edge("B".to_string(), "C".to_string(), 1.0, "link".to_string());

        let centrality = topo.get_centrality("A");
        assert!(centrality > 0.0);
    }

    #[test]
    fn test_subgraph() {
        let mut topo = TopologicalIndex::new();

        topo.add_edge("A".to_string(), "B".to_string(), 1.0, "link".to_string());
        topo.add_edge("B".to_string(), "C".to_string(), 1.0, "link".to_string());
        topo.add_edge("C".to_string(), "D".to_string(), 1.0, "link".to_string());

        let subgraph = topo.get_subgraph("B", 1);
        assert!(subgraph.contains(&"B".to_string()));
        assert!(subgraph.contains(&"A".to_string()));
        assert!(subgraph.contains(&"C".to_string()));
    }
}
