//! Progressive skill and note loading.
//!
//! Method playbooks live as plain Markdown files with optional YAML
//! frontmatter. There are no embeddings and no vector store: a skill is only
//! injected into a planner prompt when recon or code analysis has produced a
//! matching technology or vulnerability-class signal. The rest of the library
//! stays off the prompt.
//!
//! Layout:
//!
//! ```text
//! ~/.feral/skills/*.md      user-wide playbooks
//! .feral/skills/*.md        engagement-local playbooks
//! .feral/notes.md           free-form engagement notes (always bounded)
//! ```
//!
//! A skill file looks like:
//!
//! ```markdown
//! ---
//! name: idor-object-ids
//! vuln_classes: idor, auth_bypass
//! triggers: basket, invoice, order
//! tech: express, node
//! ---
//! ## Object identifiers
//! - Swap sequential ids ...
//! ```

use std::path::{Path, PathBuf};
use std::str::FromStr;

use crate::tool::VulnClass;

/// Signals gathered by recon or static analysis. Skills match these, not raw
/// response bodies or scanner logs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Signals {
    pub technologies: Vec<String>,
    pub vuln_classes: Vec<VulnClass>,
    pub routes: Vec<String>,
}

impl Signals {
    pub fn push_technology(&mut self, tech: impl Into<String>) {
        let tech = tech.into().to_ascii_lowercase();
        if !tech.trim().is_empty() && !self.technologies.contains(&tech) {
            self.technologies.push(tech);
        }
    }

    pub fn push_class(&mut self, class: VulnClass) {
        if !self.vuln_classes.contains(&class) {
            self.vuln_classes.push(class);
        }
    }

    pub fn push_route(&mut self, route: impl Into<String>) {
        let route = route.into();
        if !route.trim().is_empty() && !self.routes.contains(&route) {
            self.routes.push(route);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.technologies.is_empty() && self.vuln_classes.is_empty() && self.routes.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skill {
    pub name: String,
    pub vuln_classes: Vec<VulnClass>,
    pub triggers: Vec<String>,
    pub technologies: Vec<String>,
    pub body: String,
    pub source: PathBuf,
}

impl Skill {
    /// Parse one Markdown skill. Frontmatter is a flat `key: value` map; a
    /// missing or malformed block is not fatal, it just yields an untargeted
    /// skill that only loads when no signals filter it out.
    pub fn parse(source: impl Into<PathBuf>, markdown: &str) -> Self {
        let source = source.into();
        let fields = split_frontmatter(markdown);
        let name = fields
            .iter()
            .find(|(key, _)| key == "name")
            .map(|(_, value)| value.clone())
            .unwrap_or_else(|| {
                source
                    .file_stem()
                    .and_then(|stem| stem.to_str())
                    .unwrap_or("skill")
                    .to_string()
            });

        let vuln_classes = fields
            .iter()
            .find(|(key, _)| key == "vuln_classes" || key == "vuln_class")
            .map(|(_, value)| {
                split_list(value)
                    .into_iter()
                    .filter_map(|entry| VulnClass::from_str(entry.trim()).ok())
                    .collect()
            })
            .unwrap_or_default();

        let triggers = fields
            .iter()
            .find(|(key, _)| key == "triggers" || key == "trigger")
            .map(|(_, value)| split_list(value))
            .unwrap_or_default();

        let technologies = fields
            .iter()
            .find(|(key, _)| key == "tech" || key == "technologies")
            .map(|(_, value)| {
                split_list(value)
                    .into_iter()
                    .map(|entry| entry.to_ascii_lowercase())
                    .collect()
            })
            .unwrap_or_default();

        Self {
            name,
            vuln_classes,
            triggers,
            technologies,
            body: strip_frontmatter(markdown).to_string(),
            source,
        }
    }

    /// A skill with no targeting metadata is always considered relevant.
    fn is_targeted(&self) -> bool {
        !self.vuln_classes.is_empty() || !self.triggers.is_empty() || !self.technologies.is_empty()
    }

    pub fn matches(&self, signals: &Signals) -> bool {
        if !self.is_targeted() {
            return true;
        }
        if self
            .vuln_classes
            .iter()
            .any(|class| signals.vuln_classes.contains(class))
        {
            return true;
        }
        let haystack: Vec<String> = signals
            .technologies
            .iter()
            .cloned()
            .chain(signals.routes.iter().cloned())
            .map(|value| value.to_ascii_lowercase())
            .collect();
        self.technologies
            .iter()
            .chain(self.triggers.iter())
            .any(|needle| haystack.iter().any(|value| value.contains(needle.as_str())))
    }
}

/// The loaded playbooks and engagement notes for one engagement.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SkillSet {
    pub skills: Vec<Skill>,
    pub notes: Option<String>,
}

impl SkillSet {
    /// Load `~/.feral/skills/*.md`, `./.feral/skills/*.md` and
    /// `./.feral/notes.md`. Missing directories are normal, not errors.
    pub fn load_default() -> Self {
        let mut set = Self::default();
        if let Ok(home) = std::env::var("HOME") {
            set.extend_dir(Path::new(&home).join(".feral").join("skills"));
        }
        set.extend_dir(Path::new(".feral").join("skills"));
        set.load_notes(Path::new(".feral").join("notes.md"));
        set
    }

    pub fn load(skills_dir: &Path, notes: Option<&Path>) -> Self {
        let mut set = Self::default();
        set.extend_dir(skills_dir.to_path_buf());
        if let Some(notes) = notes {
            set.load_notes(notes.to_path_buf());
        }
        set
    }

    fn extend_dir(&mut self, dir: PathBuf) {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return;
        };
        let mut paths: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "md"))
            .collect();
        paths.sort();
        for path in paths {
            match std::fs::read_to_string(&path) {
                Ok(text) => self.skills.push(Skill::parse(path, &text)),
                Err(err) => tracing::warn!(path = %path.display(), %err, "cannot read skill"),
            }
        }
    }

    fn load_notes(&mut self, path: PathBuf) {
        if let Ok(text) = std::fs::read_to_string(&path) {
            if !text.trim().is_empty() {
                self.notes = Some(text);
            }
        }
    }

    pub fn add(&mut self, skill: Skill) {
        self.skills.push(skill);
    }

    /// Only the skills whose frontmatter matches the observed signals.
    pub fn matching(&self, signals: &Signals) -> Vec<&Skill> {
        self.skills
            .iter()
            .filter(|skill| skill.matches(signals))
            .collect()
    }

    /// Bounded prompt slice: matched playbooks first, then a capped notes
    /// excerpt. Never more than `max_chars` characters in total.
    pub fn prompt_context(&self, signals: &Signals, max_chars: usize) -> String {
        let mut context = String::new();
        for skill in self.matching(signals) {
            let block = format!(
                "[skill: {} @ {}]\n{}\n\n",
                skill.name,
                skill.source.display(),
                skill.body.trim()
            );
            if context.len() + block.len() > max_chars {
                let remaining = max_chars.saturating_sub(context.len());
                context.extend(block.chars().take(remaining));
                return context;
            }
            context.push_str(&block);
        }

        if let Some(notes) = &self.notes {
            let remaining = max_chars.saturating_sub(context.len());
            if remaining > 0 {
                context.push_str("[engagement notes]\n");
                let budget = remaining.saturating_sub("[engagement notes]\n".len());
                context.extend(notes.trim().chars().take(budget));
            }
        }
        context
    }

    /// Signals a skill set could target, used to seed the planner when recon
    /// has not produced anything yet.
    pub fn advertised_classes(&self) -> Vec<VulnClass> {
        let mut classes = Vec::new();
        for skill in &self.skills {
            for class in &skill.vuln_classes {
                if !classes.contains(class) {
                    classes.push(*class);
                }
            }
        }
        classes
    }
}

fn split_frontmatter(markdown: &str) -> Vec<(String, String)> {
    let trimmed = markdown.trim_start_matches('\u{feff}').trim_start();
    let Some(rest) = trimmed.strip_prefix("---") else {
        return Vec::new();
    };
    let Some(end) = rest.find("\n---") else {
        return Vec::new();
    };
    rest[..end]
        .lines()
        .filter_map(|line| {
            let (key, value) = line.split_once(':')?;
            let key = key.trim().to_ascii_lowercase();
            if key.is_empty() {
                return None;
            }
            Some((key, value.trim().trim_matches('"').to_string()))
        })
        .collect()
}

/// Body without the frontmatter block.
fn strip_frontmatter(markdown: &str) -> &str {
    let trimmed = markdown.trim_start_matches('\u{feff}').trim_start();
    let Some(rest) = trimmed.strip_prefix("---") else {
        return markdown;
    };
    let Some(end) = rest.find("\n---") else {
        return markdown;
    };
    let body = &rest[end + 4..];
    body.trim_start()
}

fn split_list(value: &str) -> Vec<String> {
    value
        .trim_matches(|ch| ch == '[' || ch == ']')
        .split([',', ';'])
        .map(|entry| entry.trim().trim_matches('"').to_string())
        .filter(|entry| !entry.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const IDOR: &str = "---\nname: idor-object-ids\nvuln_classes: idor, auth_bypass\ntriggers: basket, invoice\ntech: express\n---\n## Object ids\n- swap sequential identifiers\n";

    #[test]
    fn parses_frontmatter_and_body() {
        let skill = Skill::parse("idor.md", IDOR);
        assert_eq!(skill.name, "idor-object-ids");
        assert_eq!(
            skill.vuln_classes,
            vec![VulnClass::Idor, VulnClass::AuthBypass]
        );
        assert_eq!(skill.triggers, vec!["basket", "invoice"]);
        assert_eq!(skill.technologies, vec!["express"]);
        assert!(skill.body.starts_with("## Object ids"));
        assert!(!skill.body.contains("vuln_classes"));
    }

    #[test]
    fn matching_uses_classes_tech_and_triggers() {
        let skill = Skill::parse("idor.md", IDOR);

        let mut by_class = Signals::default();
        by_class.push_class(VulnClass::Idor);
        assert!(skill.matches(&by_class));

        let mut by_tech = Signals::default();
        by_tech.push_technology("express-js");
        assert!(skill.matches(&by_tech));

        let mut by_route = Signals::default();
        by_route.push_route("/rest/basket/7");
        assert!(skill.matches(&by_route));

        let mut unrelated = Signals::default();
        unrelated.push_technology("ghidra");
        unrelated.push_class(VulnClass::Xss);
        assert!(!skill.matches(&unrelated));
    }

    #[test]
    fn prompt_context_stays_bounded_and_only_includes_matches() {
        let mut set = SkillSet::default();
        set.add(Skill::parse("idor.md", IDOR));
        set.add(Skill::parse(
            "xss.md",
            "---\nname: xss\nvuln_classes: xss\n---\n- probe reflected parameters\n",
        ));
        set.notes = Some("scope: staging only\n".repeat(200));

        let mut signals = Signals::default();
        signals.push_class(VulnClass::Idor);
        let context = set.prompt_context(&signals, 400);

        assert!(context.len() <= 400);
        assert!(context.contains("idor-object-ids"));
        assert!(!context.contains("[skill: xss"));
    }

    #[test]
    fn missing_frontmatter_means_always_relevant() {
        let skill = Skill::parse("notes.md", "# free form\n- try things\n");
        assert!(skill.matches(&Signals::default()));
        assert_eq!(skill.name, "notes");
    }
}
