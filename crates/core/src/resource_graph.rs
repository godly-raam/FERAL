use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::ledger::Endpoint;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum LifecycleVerb {
    Create,
    Read,
    Update,
    Delete,
}

impl LifecycleVerb {
    pub fn as_str(self) -> &'static str {
        match self {
            LifecycleVerb::Create => "create",
            LifecycleVerb::Read => "read",
            LifecycleVerb::Update => "update",
            LifecycleVerb::Delete => "delete",
        }
    }

    pub fn pass(self) -> usize {
        match self {
            LifecycleVerb::Create | LifecycleVerb::Read => 1,
            LifecycleVerb::Update => 2,
            LifecycleVerb::Delete => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceOperation {
    pub target: String,
    pub method: String,
    pub route: String,
    pub parameter: Option<String>,
    pub source: String,
    pub resource_type: String,
    pub verb: LifecycleVerb,
    pub output_type: Option<String>,
    pub input_type: Option<String>,
}

impl ResourceOperation {
    pub fn from_endpoint(endpoint: &Endpoint) -> Self {
        let verb = classify_verb(&endpoint.method, &endpoint.route, &endpoint.source);
        let resource_type = resource_type_of(&endpoint.route);
        let titled = title_case(&resource_type);
        let output_type =
            matches!(verb, LifecycleVerb::Create | LifecycleVerb::Read).then(|| titled.clone());
        let input_type = matches!(verb, LifecycleVerb::Update | LifecycleVerb::Delete)
            .then(|| titled.clone())
            .or_else(|| {
                (endpoint.route.contains('{')
                    || endpoint
                        .parameter
                        .as_deref()
                        .is_some_and(is_identifier_parameter))
                .then_some(titled)
            });
        Self {
            target: endpoint.target.clone(),
            method: endpoint.method.to_ascii_uppercase(),
            route: endpoint.route.clone(),
            parameter: endpoint.parameter.clone(),
            source: endpoint.source.clone(),
            resource_type,
            verb,
            output_type,
            input_type,
        }
    }

    pub fn with_types(mut self, output_type: Option<String>, input_type: Option<String>) -> Self {
        self.output_type = output_type;
        self.input_type = input_type;
        self
    }

    pub fn with_resource_type(mut self, resource_type: impl Into<String>) -> Self {
        self.resource_type = resource_type.into();
        self
    }

    pub fn has_identifier(&self) -> bool {
        self.parameter
            .as_deref()
            .is_some_and(is_identifier_parameter)
            || self.route.contains('{')
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ResourceEdge {
    pub from: usize,
    pub to: usize,
    pub resource_type: String,
    pub field: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResourcePasses {
    pub pass1_create_read: Vec<usize>,
    pub pass2_update: Vec<usize>,
    pub pass3_delete: Vec<usize>,
}

impl ResourcePasses {
    pub fn ordered(&self) -> Vec<usize> {
        let mut out = Vec::new();
        out.extend(self.pass1_create_read.iter().copied());
        out.extend(self.pass2_update.iter().copied());
        out.extend(self.pass3_delete.iter().copied());
        out
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResourceGraph {
    operations: Vec<ResourceOperation>,
    edges: Vec<ResourceEdge>,
}

impl ResourceGraph {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_endpoints(endpoints: &[Endpoint]) -> Self {
        let operations = endpoints
            .iter()
            .map(ResourceOperation::from_endpoint)
            .collect();
        Self::from_operations(operations)
    }

    pub fn from_operations(operations: Vec<ResourceOperation>) -> Self {
        let mut graph = Self {
            operations,
            edges: Vec::new(),
        };
        graph.infer_edges();
        graph
    }

    pub fn add_operation(&mut self, operation: ResourceOperation) {
        self.operations.push(operation);
        self.infer_edges();
    }

    pub fn operations(&self) -> &[ResourceOperation] {
        &self.operations
    }

    pub fn edges(&self) -> &[ResourceEdge] {
        &self.edges
    }

    pub fn passes(&self) -> ResourcePasses {
        let mut indexed: Vec<(usize, &ResourceOperation)> =
            self.operations.iter().enumerate().collect();
        indexed.sort_by(|(left_index, left), (right_index, right)| {
            left.verb
                .pass()
                .cmp(&right.verb.pass())
                .then_with(|| left.verb.cmp(&right.verb))
                .then_with(|| left.route.cmp(&right.route))
                .then_with(|| left.method.cmp(&right.method))
                .then_with(|| left.target.cmp(&right.target))
                .then_with(|| left_index.cmp(right_index))
        });
        let mut passes = ResourcePasses::default();
        for (index, operation) in indexed {
            match operation.verb.pass() {
                1 => passes.pass1_create_read.push(index),
                2 => passes.pass2_update.push(index),
                _ => passes.pass3_delete.push(index),
            }
        }
        passes
    }

    pub fn ordered_operations(&self) -> Vec<&ResourceOperation> {
        self.passes()
            .ordered()
            .into_iter()
            .filter_map(|index| self.operations.get(index))
            .collect()
    }

    fn infer_edges(&mut self) {
        let mut edges = Vec::new();
        for (from, producer) in self.operations.iter().enumerate() {
            if !matches!(producer.verb, LifecycleVerb::Create | LifecycleVerb::Read) {
                continue;
            }
            let Some(output_type) = producer.output_type.as_deref() else {
                continue;
            };
            for (to, consumer) in self.operations.iter().enumerate() {
                if from == to {
                    continue;
                }
                let type_match = consumer
                    .input_type
                    .as_deref()
                    .is_some_and(|input| input.eq_ignore_ascii_case(output_type));
                let path_match = consumer.resource_type == producer.resource_type
                    && consumer.has_identifier()
                    && consumer.verb.pass() >= producer.verb.pass();
                if !type_match && !path_match {
                    continue;
                }
                if consumer.verb == LifecycleVerb::Create && consumer.route == producer.route {
                    continue;
                }
                let field = consumer
                    .parameter
                    .clone()
                    .or_else(|| first_placeholder(&consumer.route))
                    .unwrap_or_else(|| format!("{output_type}.id"));
                edges.push(ResourceEdge {
                    from,
                    to,
                    resource_type: producer.resource_type.clone(),
                    field,
                });
            }
        }
        edges.sort();
        edges.dedup();
        self.edges = edges;
    }

    pub fn edges_from(&self, index: usize) -> Vec<&ResourceEdge> {
        self.edges
            .iter()
            .filter(|edge| edge.from == index)
            .collect()
    }

    pub fn consumers_of(&self, index: usize) -> Vec<&ResourceOperation> {
        let seen: BTreeSet<usize> = self
            .edges
            .iter()
            .filter(|edge| edge.from == index)
            .map(|edge| edge.to)
            .collect();
        seen.into_iter()
            .filter_map(|to| self.operations.get(to))
            .collect()
    }

    pub fn topological_operations(&self) -> Vec<&ResourceOperation> {
        let mut visited = BTreeSet::new();
        let mut active = BTreeSet::new();
        let mut ordered = Vec::new();
        for index in self.passes().ordered() {
            self.visit_topological(index, &mut visited, &mut active, &mut ordered);
        }
        ordered
    }

    fn visit_topological<'a>(
        &'a self,
        index: usize,
        visited: &mut BTreeSet<usize>,
        active: &mut BTreeSet<usize>,
        ordered: &mut Vec<&'a ResourceOperation>,
    ) {
        if visited.contains(&index) || active.contains(&index) {
            return;
        }
        let Some(operation) = self.operations.get(index) else {
            return;
        };
        active.insert(index);
        visited.insert(index);
        ordered.push(operation);
        let mut sorted: Vec<usize> = self
            .edges
            .iter()
            .filter(|edge| edge.from == index)
            .map(|edge| edge.to)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        sorted.sort_by(|left, right| {
            self.operations
                .get(*left)
                .map(operation_sort_key)
                .cmp(&self.operations.get(*right).map(operation_sort_key))
                .then_with(|| left.cmp(right))
        });
        for consumer in sorted {
            self.visit_topological(consumer, visited, active, ordered);
        }
        active.remove(&index);
    }
}

fn operation_sort_key(operation: &ResourceOperation) -> (usize, LifecycleVerb, &str, &str, &str) {
    (
        operation.verb.pass(),
        operation.verb,
        operation.route.as_str(),
        operation.method.as_str(),
        operation.target.as_str(),
    )
}

pub fn classify_verb(method: &str, route: &str, source: &str) -> LifecycleVerb {
    let upper = method.to_ascii_uppercase();
    let field = route
        .split('#')
        .nth(1)
        .unwrap_or_default()
        .to_ascii_lowercase();
    let route_lower = route.to_ascii_lowercase();
    if route_lower.contains("#") || source == "graphql" {
        if field.starts_with("delete") || field.starts_with("remove") {
            return LifecycleVerb::Delete;
        }
        if field.starts_with("update") || field.starts_with("edit") || field.starts_with("patch") {
            return LifecycleVerb::Update;
        }
        if field.starts_with("create") || field.starts_with("add") || field.starts_with("new") {
            return LifecycleVerb::Create;
        }
        if upper == "POST" && field.ends_with("s") && field.starts_with("get") {
            return LifecycleVerb::Read;
        }
        return LifecycleVerb::Read;
    }
    match upper.as_str() {
        "GET" | "HEAD" | "OPTIONS" => LifecycleVerb::Read,
        "DELETE" => LifecycleVerb::Delete,
        "PUT" | "PATCH" => LifecycleVerb::Update,
        "POST" => {
            let last = route_lower
                .split(['/', '?', '#'])
                .rfind(|segment| !segment.is_empty())
                .unwrap_or_default();
            if last.starts_with("delete") || last.starts_with("remove") {
                LifecycleVerb::Delete
            } else if last.starts_with("update") || last.starts_with("edit") {
                LifecycleVerb::Update
            } else {
                LifecycleVerb::Create
            }
        }
        _ => LifecycleVerb::Read,
    }
}

pub fn resource_type_of(route: &str) -> String {
    if let Some(field) = route.split('#').nth(1) {
        let lower = field.to_ascii_lowercase();
        for prefix in [
            "create", "update", "delete", "remove", "edit", "patch", "add", "new", "get", "list",
            "find", "read",
        ] {
            if let Some(rest) = lower.strip_prefix(prefix) {
                if !rest.is_empty() {
                    return singularize(rest.trim_matches('_'));
                }
            }
        }
        return singularize(lower.trim_matches('_'));
    }
    let path = route.split('?').next().unwrap_or(route);
    let segments: Vec<&str> = path
        .split('/')
        .filter(|segment| {
            !segment.is_empty()
                && !segment.starts_with('{')
                && !segment.chars().all(|ch| ch.is_ascii_digit())
                && !matches!(
                    segment.to_ascii_lowercase().as_str(),
                    "api" | "rest" | "v1" | "v2" | "v3" | "graphql" | "internal" | "admin"
                )
        })
        .collect();
    let raw = segments
        .iter()
        .rev()
        .find(|segment| !segment.starts_with(':'))
        .copied()
        .unwrap_or("resource");
    singularize(&raw.to_ascii_lowercase())
}

fn singularize(word: &str) -> String {
    if word.len() > 3 && word.ends_with("ies") {
        return format!("{}y", &word[..word.len() - 3]);
    }
    if word.len() > 2 && word.ends_with('s') && !word.ends_with("ss") {
        return word[..word.len() - 1].to_string();
    }
    word.to_string()
}

fn title_case(value: &str) -> String {
    let mut chars = value.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
        None => String::new(),
    }
}

fn is_identifier_parameter(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "id" || lower.ends_with("id") || lower.contains("uuid") || lower.ends_with("_id")
}

fn first_placeholder(route: &str) -> Option<String> {
    let start = route.find('{')?;
    let rest = &route[start + 1..];
    let end = rest.find('}')?;
    Some(rest[..end].to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn endpoint(method: &str, route: &str) -> Endpoint {
        Endpoint {
            target: "http://127.0.0.1:3000".to_string(),
            method: method.to_string(),
            route: route.to_string(),
            parameter: None,
            technology: None,
            source: "openapi".to_string(),
        }
    }

    #[test]
    fn orders_operations_into_create_read_update_delete_passes() {
        let graph = ResourceGraph::from_endpoints(&[
            endpoint("DELETE", "/api/orders/{id}"),
            endpoint("PATCH", "/api/orders/{id}"),
            endpoint("GET", "/api/orders/{id}"),
            endpoint("POST", "/api/orders"),
        ]);
        let passes = graph.passes();
        assert_eq!(passes.pass1_create_read.len(), 2);
        assert_eq!(passes.pass2_update.len(), 1);
        assert_eq!(passes.pass3_delete.len(), 1);
        let ordered: Vec<(LifecycleVerb, String)> = graph
            .ordered_operations()
            .into_iter()
            .map(|operation| (operation.verb, operation.route.clone()))
            .collect();
        assert_eq!(
            ordered[0],
            (LifecycleVerb::Create, "/api/orders".to_string())
        );
        assert_eq!(
            ordered[1],
            (LifecycleVerb::Read, "/api/orders/{id}".to_string())
        );
        assert_eq!(
            ordered[2],
            (LifecycleVerb::Update, "/api/orders/{id}".to_string())
        );
        assert_eq!(
            ordered[3],
            (LifecycleVerb::Delete, "/api/orders/{id}".to_string())
        );
    }

    #[test]
    fn infers_producer_consumer_edges_between_create_and_object_operations() {
        let graph = ResourceGraph::from_endpoints(&[
            endpoint("POST", "/api/orders"),
            endpoint("GET", "/api/orders/{id}"),
            endpoint("PATCH", "/api/orders/{id}"),
            endpoint("DELETE", "/api/orders/{id}"),
        ]);
        let create_index = graph
            .operations()
            .iter()
            .position(|operation| operation.verb == LifecycleVerb::Create)
            .expect("create");
        let consumers = graph.consumers_of(create_index);
        assert_eq!(consumers.len(), 3);
        assert!(consumers.iter().any(|op| op.verb == LifecycleVerb::Read));
        assert!(consumers.iter().any(|op| op.verb == LifecycleVerb::Update));
        assert!(consumers.iter().any(|op| op.verb == LifecycleVerb::Delete));
        assert!(graph
            .edges_from(create_index)
            .iter()
            .all(|edge| edge.resource_type == "order" && edge.field == "id"));
    }

    #[test]
    fn cyclic_graphql_type_edges_terminate_deterministically() {
        let operations = vec![
            ResourceOperation::from_endpoint(&endpoint("POST", "/graphql#user"))
                .with_resource_type("user")
                .with_types(Some("User".to_string()), Some("User".to_string())),
            ResourceOperation::from_endpoint(&endpoint("POST", "/graphql#friend"))
                .with_resource_type("user")
                .with_types(Some("User".to_string()), Some("User".to_string())),
            ResourceOperation::from_endpoint(&endpoint("POST", "/graphql#post"))
                .with_resource_type("post")
                .with_types(Some("Post".to_string()), Some("User".to_string())),
        ];
        let graph = ResourceGraph::from_operations(operations);
        assert!(graph
            .edges()
            .iter()
            .any(|edge| edge.from == 0 && edge.to == 1));
        assert!(graph
            .edges()
            .iter()
            .any(|edge| edge.from == 1 && edge.to == 0));
        let first: Vec<&str> = graph
            .topological_operations()
            .into_iter()
            .map(|operation| operation.route.as_str())
            .collect();
        let second: Vec<&str> = graph
            .topological_operations()
            .into_iter()
            .map(|operation| operation.route.as_str())
            .collect();
        assert_eq!(first, second);
        assert_eq!(first.len(), 3);
        assert_eq!(graph.passes().ordered().len(), 3);
    }

    #[test]
    fn recursive_user_post_user_schema_cycle_terminates() {
        let operations = vec![
            ResourceOperation::from_endpoint(&endpoint("POST", "/graphql#user"))
                .with_resource_type("user")
                .with_types(Some("User".to_string()), Some("Post".to_string())),
            ResourceOperation::from_endpoint(&endpoint("POST", "/graphql#post"))
                .with_resource_type("post")
                .with_types(Some("Post".to_string()), Some("User".to_string())),
        ];
        let graph = ResourceGraph::from_operations(operations);
        assert!(graph
            .edges()
            .iter()
            .any(|edge| edge.from == 0 && edge.to == 1 && edge.resource_type == "user"));
        assert!(graph
            .edges()
            .iter()
            .any(|edge| edge.from == 1 && edge.to == 0 && edge.resource_type == "post"));
        let ordered: Vec<&str> = graph
            .topological_operations()
            .into_iter()
            .map(|operation| operation.route.as_str())
            .collect();
        assert_eq!(ordered.len(), 2);
        assert_eq!(graph.passes().ordered().len(), 2);
    }

    #[test]
    fn unifies_graphql_query_and_mutation_operations_with_typed_edges() {
        let operations = vec![
            ResourceOperation::from_endpoint(&endpoint("POST", "/graphql#createOrder"))
                .with_resource_type("order")
                .with_types(Some("Order".to_string()), None),
            ResourceOperation::from_endpoint(&endpoint("POST", "/graphql#updateOrder"))
                .with_resource_type("order")
                .with_types(None, Some("Order".to_string())),
            ResourceOperation::from_endpoint(&endpoint("POST", "/graphql#deleteOrder"))
                .with_resource_type("order")
                .with_types(None, Some("Order".to_string())),
            ResourceOperation::from_endpoint(&endpoint("POST", "/graphql#orders"))
                .with_resource_type("order")
                .with_types(Some("Order".to_string()), None),
        ];
        let graph = ResourceGraph::from_operations(operations);
        assert_eq!(graph.operations()[0].verb, LifecycleVerb::Create);
        assert_eq!(graph.operations()[1].verb, LifecycleVerb::Update);
        assert_eq!(graph.operations()[2].verb, LifecycleVerb::Delete);
        assert_eq!(graph.operations()[3].verb, LifecycleVerb::Read);
        assert!(graph
            .edges()
            .iter()
            .any(|edge| edge.from == 0 && edge.to == 1));
        assert!(graph
            .edges()
            .iter()
            .any(|edge| edge.from == 0 && edge.to == 2));
        let ordered: Vec<LifecycleVerb> = graph
            .ordered_operations()
            .into_iter()
            .map(|operation| operation.verb)
            .collect();
        let first_update = ordered
            .iter()
            .position(|verb| *verb == LifecycleVerb::Update)
            .expect("update");
        let first_delete = ordered
            .iter()
            .position(|verb| *verb == LifecycleVerb::Delete)
            .expect("delete");
        let last_read = ordered
            .iter()
            .rposition(|verb| matches!(verb, LifecycleVerb::Read | LifecycleVerb::Create))
            .expect("read/create");
        assert!(last_read < first_update && first_update < first_delete);
    }
}
