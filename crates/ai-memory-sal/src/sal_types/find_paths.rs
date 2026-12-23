// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Backend-agnostic bounded BFS enumerator for `find_paths` (#3196), lifted
//! from `crate::storage::find_paths` (`ai-memory-sal` L3 leaf).

/// Zero-sized signal that a [`FindPathsTraversal`] hit its materialised-prefix budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraversalBudgetExceeded;

/// Backend-agnostic level-by-level BFS enumerator for `find_paths` (#3196).
pub struct FindPathsTraversal {
    target: String,
    budget: usize,
    frontier: Vec<Vec<String>>,
    completed: Vec<Vec<String>>,
    prefixes: usize,
}

impl FindPathsTraversal {
    /// Seed the traversal at `source`.
    #[must_use]
    pub fn seed(source: &str, target: &str, budget: usize) -> Self {
        Self {
            target: target.to_string(),
            budget,
            frontier: vec![vec![source.to_string()]],
            completed: Vec::new(),
            prefixes: 1,
        }
    }

    /// Distinct end-nodes of the current frontier (first-seen order).
    #[must_use]
    pub fn frontier_nodes(&self) -> Vec<String> {
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        let mut out = Vec::new();
        for prefix in &self.frontier {
            if let Some(end) = prefix.last()
                && seen.insert(end.as_str())
            {
                out.push(end.clone());
            }
        }
        out
    }

    /// Whether the frontier is exhausted (no further hop can extend it).
    #[must_use]
    pub fn frontier_is_empty(&self) -> bool {
        self.frontier.is_empty()
    }

    /// Extend every frontier prefix by one hop using `adjacency`.
    ///
    /// # Errors
    ///
    /// [`TraversalBudgetExceeded`] the moment the prefix count would exceed `budget`.
    pub fn expand(
        &mut self,
        adjacency: &std::collections::HashMap<String, Vec<String>>,
    ) -> Result<(), TraversalBudgetExceeded> {
        let mut next: Vec<Vec<String>> = Vec::new();
        for prefix in &self.frontier {
            let Some(end) = prefix.last() else { continue };
            let Some(neighbours) = adjacency.get(end) else {
                continue;
            };
            for neighbour in neighbours {
                if prefix.iter().any(|node| node == neighbour) {
                    continue;
                }
                self.prefixes += 1;
                if self.prefixes > self.budget {
                    return Err(TraversalBudgetExceeded);
                }
                let mut extended = Vec::with_capacity(prefix.len() + 1);
                extended.extend_from_slice(prefix);
                extended.push(neighbour.clone());
                if neighbour == &self.target {
                    self.completed.push(extended.clone());
                }
                next.push(extended);
            }
        }
        self.frontier = next;
        Ok(())
    }

    /// Order completed paths shortest-first, then lexicographically.
    #[must_use]
    pub fn finish(mut self) -> Vec<Vec<String>> {
        self.completed
            .sort_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
        self.completed
    }

    /// Number of completed paths found so far.
    #[must_use]
    pub fn completed_len(&self) -> usize {
        self.completed.len()
    }
}
