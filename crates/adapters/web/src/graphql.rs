use std::collections::{BTreeMap, BTreeSet};

use crate::import::ImportedEndpoint;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphqlArgument {
    pub name: String,
    pub type_ref: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphqlOperation {
    pub kind: String,
    pub field: String,
    pub return_type: String,
    pub arguments: Vec<GraphqlArgument>,
    pub input_type: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Ident(String),
    StringLit(String),
    Punct(char),
}

fn tokenize(raw: &str) -> Vec<Token> {
    let chars: Vec<char> = raw.chars().collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        if ch.is_whitespace() || ch == ',' || ch == ';' {
            i += 1;
            continue;
        }
        if ch == '#' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if ch == '"' {
            if i + 2 < chars.len() && chars[i + 1] == '"' && chars[i + 2] == '"' {
                i += 3;
                let mut value = String::new();
                while i < chars.len() {
                    if i + 2 < chars.len()
                        && chars[i] == '"'
                        && chars[i + 1] == '"'
                        && chars[i + 2] == '"'
                    {
                        i += 3;
                        break;
                    }
                    value.push(chars[i]);
                    i += 1;
                }
                out.push(Token::StringLit(value));
                continue;
            }
            i += 1;
            let mut value = String::new();
            while i < chars.len() {
                let current = chars[i];
                if current == '\\' && i + 1 < chars.len() {
                    value.push(chars[i + 1]);
                    i += 2;
                    continue;
                }
                i += 1;
                if current == '"' {
                    break;
                }
                value.push(current);
            }
            out.push(Token::StringLit(value));
            continue;
        }
        if ch == '.' && i + 2 < chars.len() && chars[i + 1] == '.' && chars[i + 2] == '.' {
            out.push(Token::Punct('.'));
            i += 3;
            continue;
        }
        if ch.is_ascii_alphabetic() || ch == '_' {
            let start = i;
            i += 1;
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            out.push(Token::Ident(chars[start..i].iter().collect()));
            continue;
        }
        if ch.is_ascii_digit() || ch == '-' {
            i += 1;
            while i < chars.len()
                && (chars[i].is_ascii_alphanumeric() || chars[i] == '.' || chars[i] == '-')
            {
                i += 1;
            }
            out.push(Token::Ident("0".to_string()));
            continue;
        }
        out.push(Token::Punct(ch));
        i += 1;
    }
    out
}

fn ident(tokens: &[Token], index: &mut usize) -> Option<String> {
    match tokens.get(*index) {
        Some(Token::Ident(name)) => {
            *index += 1;
            Some(name.clone())
        }
        _ => None,
    }
}

fn skip_directives(tokens: &[Token], index: &mut usize) {
    while matches!(tokens.get(*index), Some(Token::Punct('@'))) {
        *index += 1;
        let _ = ident(tokens, index);
        if matches!(tokens.get(*index), Some(Token::Punct('('))) {
            skip_balanced(tokens, index, '(', ')');
        }
    }
}

fn skip_balanced(tokens: &[Token], index: &mut usize, open: char, close: char) {
    if !matches!(tokens.get(*index), Some(Token::Punct(ch)) if *ch == open) {
        return;
    }
    let mut depth = 0i32;
    while *index < tokens.len() {
        match &tokens[*index] {
            Token::Punct(ch) if *ch == open => depth += 1,
            Token::Punct(ch) if *ch == close => {
                depth -= 1;
                if depth == 0 {
                    *index += 1;
                    break;
                }
            }
            _ => {}
        }
        *index += 1;
    }
}

fn parse_type_ref(tokens: &[Token], index: &mut usize) -> Option<String> {
    let mut rendered = String::new();
    match tokens.get(*index) {
        Some(Token::Punct('[')) => {
            *index += 1;
            rendered.push('[');
            rendered.push_str(&parse_type_ref(tokens, index)?);
            rendered.push(']');
            if matches!(tokens.get(*index), Some(Token::Punct(']'))) {
                *index += 1;
            }
        }
        Some(Token::Ident(name)) => {
            rendered.push_str(name);
            *index += 1;
        }
        _ => return None,
    }
    if matches!(tokens.get(*index), Some(Token::Punct('!'))) {
        rendered.push('!');
        *index += 1;
    }
    Some(rendered)
}

fn base_type(type_ref: &str) -> String {
    type_ref
        .chars()
        .filter(|ch| !matches!(ch, '[' | ']' | '!'))
        .collect()
}

fn parse_arguments(tokens: &[Token], index: &mut usize) -> Vec<GraphqlArgument> {
    let mut args = Vec::new();
    if !matches!(tokens.get(*index), Some(Token::Punct('('))) {
        return args;
    }
    *index += 1;
    let mut depth = 0i32;
    while *index < tokens.len() {
        match &tokens[*index] {
            Token::Punct(')') if depth == 0 => {
                *index += 1;
                break;
            }
            Token::Punct('(') => {
                depth += 1;
                *index += 1;
                continue;
            }
            Token::StringLit(_) => {
                *index += 1;
                continue;
            }
            _ => {}
        }
        let Some(name) = ident(tokens, index) else {
            *index += 1;
            continue;
        };
        if name.starts_with("__") {
            continue;
        }
        if !matches!(tokens.get(*index), Some(Token::Punct(':'))) {
            continue;
        }
        *index += 1;
        let Some(type_ref) = parse_type_ref(tokens, index) else {
            continue;
        };
        args.push(GraphqlArgument { name, type_ref });
        if matches!(tokens.get(*index), Some(Token::Punct('='))) {
            *index += 1;
            match tokens.get(*index) {
                Some(Token::Punct('[')) => skip_balanced(tokens, index, '[', ']'),
                Some(Token::Punct('{')) => skip_balanced(tokens, index, '{', '}'),
                Some(Token::Punct('(')) => skip_balanced(tokens, index, '(', ')'),
                Some(_) => *index += 1,
                None => {}
            }
        }
    }
    args
}

#[derive(Debug, Clone)]
struct FieldDef {
    name: String,
    arguments: Vec<GraphqlArgument>,
    return_type: String,
}

fn parse_fields(tokens: &[Token]) -> Vec<FieldDef> {
    let mut fields = Vec::new();
    let mut index = 0usize;
    while index < tokens.len() {
        if matches!(tokens.get(index), Some(Token::StringLit(_))) {
            index += 1;
            continue;
        }
        let Some(name) = ident(tokens, &mut index) else {
            index += 1;
            continue;
        };
        let arguments = parse_arguments(tokens, &mut index);
        if !matches!(tokens.get(index), Some(Token::Punct(':'))) {
            while index < tokens.len() && !matches!(tokens.get(index), Some(Token::Ident(_))) {
                index += 1;
            }
            continue;
        }
        index += 1;
        let Some(return_type) = parse_type_ref(tokens, &mut index) else {
            continue;
        };
        skip_directives(tokens, &mut index);
        if matches!(tokens.get(index), Some(Token::Punct('='))) {
            index += 1;
            match tokens.get(index) {
                Some(Token::Punct('[')) => skip_balanced(tokens, &mut index, '[', ']'),
                Some(Token::Punct('{')) => skip_balanced(tokens, &mut index, '{', '}'),
                Some(Token::Punct('(')) => skip_balanced(tokens, &mut index, '(', ')'),
                Some(_) => index += 1,
                None => {}
            }
        }
        fields.push(FieldDef {
            name,
            arguments,
            return_type,
        });
    }
    fields
}

fn block_tokens(tokens: &[Token], index: &mut usize) -> Option<Vec<Token>> {
    while *index < tokens.len() && !matches!(tokens.get(*index), Some(Token::Punct('{'))) {
        *index += 1;
    }
    if *index >= tokens.len() {
        return None;
    }
    *index += 1;
    let start = *index;
    let mut depth = 1i32;
    while *index < tokens.len() {
        match &tokens[*index] {
            Token::Punct('{') => depth += 1,
            Token::Punct('}') => {
                depth -= 1;
                if depth == 0 {
                    let block = tokens[start..*index].to_vec();
                    *index += 1;
                    return Some(block);
                }
            }
            _ => {}
        }
        *index += 1;
    }
    None
}

pub(crate) fn operation_meta(
    kind: &str,
    field: &str,
    return_type: &str,
    arguments: Vec<GraphqlArgument>,
) -> GraphqlOperation {
    let input_type = arguments
        .iter()
        .map(|arg| base_type(&arg.type_ref))
        .find(|name| {
            name.chars()
                .next()
                .is_some_and(|ch| ch.is_ascii_uppercase())
                && !matches!(name.as_str(), "ID" | "String" | "Int" | "Float" | "Boolean")
        });
    GraphqlOperation {
        kind: kind.to_string(),
        field: field.to_string(),
        return_type: return_type.to_string(),
        arguments,
        input_type,
    }
}

pub fn parse_graphql_sdl(raw: &str) -> Vec<ImportedEndpoint> {
    let tokens = tokenize(raw);
    let mut index = 0usize;
    let mut object_fields: BTreeMap<String, Vec<FieldDef>> = BTreeMap::new();
    let mut input_names: BTreeSet<String> = BTreeSet::new();
    let mut query_root = "Query".to_string();
    let mut mutation_root = "Mutation".to_string();

    while index < tokens.len() {
        let Some(word) = ident(&tokens, &mut index) else {
            index += 1;
            continue;
        };
        if word == "extend" {
            continue;
        }
        if word == "schema" {
            if let Some(block) = block_tokens(&tokens, &mut index) {
                let mut cursor = 0usize;
                while cursor < block.len() {
                    let Some(operation) = ident(&block, &mut cursor) else {
                        cursor += 1;
                        continue;
                    };
                    if !matches!(block.get(cursor), Some(Token::Punct(':'))) {
                        continue;
                    }
                    cursor += 1;
                    let Some(root_name) = ident(&block, &mut cursor) else {
                        continue;
                    };
                    if operation == "query" {
                        query_root = root_name;
                    } else if operation == "mutation" {
                        mutation_root = root_name;
                    }
                }
            }
            continue;
        }
        if word != "type" && word != "input" && word != "interface" {
            continue;
        }
        let Some(name) = ident(&tokens, &mut index) else {
            continue;
        };
        let is_input = word == "input";
        if is_input {
            input_names.insert(name.clone());
        }
        if let Some(block) = block_tokens(&tokens, &mut index) {
            if word != "input" {
                object_fields.insert(name, parse_fields(&block));
            } else {
                object_fields.entry(name).or_default();
            }
        }
    }

    let mut endpoints = Vec::new();
    for (root_name, kind) in [
        (query_root.as_str(), "query"),
        (mutation_root.as_str(), "mutation"),
    ] {
        let Some(fields) = object_fields.get(root_name) else {
            continue;
        };
        for field in fields {
            if field.name.starts_with("__") {
                continue;
            }
            let parameter = field
                .arguments
                .iter()
                .find(|arg| is_identifier_name(&arg.name))
                .map(|arg| arg.name.clone());
            let route = format!("/graphql#{}", field.name);
            let summary = match &parameter {
                Some(argument) => format!(
                    "graphql {kind} {} (high-priority identifier argument: {argument})",
                    field.name
                ),
                None => format!("graphql {kind} {}", field.name),
            };
            let meta = operation_meta(
                kind,
                &field.name,
                &field.return_type,
                field.arguments.clone(),
            );
            endpoints.push(ImportedEndpoint::with_graphql(
                "POST",
                &route,
                parameter,
                None,
                "graphql",
                Some(summary),
                Some(meta),
            ));
        }
    }
    let _ = input_names;
    endpoints
}

pub(crate) fn is_identifier_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "id" || lower.ends_with("id") || lower.contains("uuid") || lower.ends_with("_id")
}

#[cfg(test)]
mod tests {
    use super::*;

    const SDL: &str = r#"
        schema { query: RootQuery mutation: RootMutation }

        "A user object"
        type User { id: ID! email: String! }

        input UpdateUserInput { email: String! }

        type RootQuery {
            user(id: ID!): User
            users: [User!]!
        }

        type RootMutation {
            createUser(email: String!): User!
            updateUser(userId: ID!, input: UpdateUserInput!): User
            deleteUser(uuid: ID!): Boolean!
        }
    "#;

    #[test]
    fn parses_queries_mutations_and_typed_metadata() {
        let endpoints = parse_graphql_sdl(SDL);
        assert_eq!(endpoints.len(), 5);
        assert!(endpoints
            .iter()
            .all(|endpoint| endpoint.method == "POST" && endpoint.source == "graphql"));
        let update = endpoints
            .iter()
            .find(|endpoint| endpoint.route == "/graphql#updateUser")
            .expect("mutation");
        assert_eq!(update.parameter.as_deref(), Some("userId"));
        assert!(update
            .summary
            .as_deref()
            .unwrap_or_default()
            .contains("graphql mutation updateUser"));
        let meta = update.graphql.as_ref().expect("typed metadata");
        assert_eq!(meta.kind, "mutation");
        assert_eq!(meta.field, "updateUser");
        assert_eq!(meta.return_type, "User");
        assert_eq!(meta.arguments.len(), 2);
        assert_eq!(meta.arguments[1].type_ref, "UpdateUserInput!");
        assert_eq!(meta.input_type.as_deref(), Some("UpdateUserInput"));
        assert!(endpoints
            .iter()
            .any(|endpoint| endpoint.route == "/graphql#users" && endpoint.parameter.is_none()));
        assert!(endpoints
            .iter()
            .any(|endpoint| endpoint.route == "/graphql#deleteUser"
                && endpoint.parameter.as_deref() == Some("uuid")));
    }

    #[test]
    fn parses_default_query_and_mutation_root_types() {
        let raw = r#"
            type Query { order(id: ID!): Order }
            type Mutation { deleteOrder(orderId: ID!): Boolean }
            type Order { id: ID! }
        "#;
        let endpoints = parse_graphql_sdl(raw);
        assert_eq!(endpoints.len(), 2);
        assert!(endpoints
            .iter()
            .any(|endpoint| endpoint.route == "/graphql#order"));
        assert!(endpoints
            .iter()
            .any(|endpoint| endpoint.route == "/graphql#deleteOrder"));
    }
}
