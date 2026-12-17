use time::OffsetDateTime;
use tokio::sync::Mutex;

use crate::chain::{ChainReasoner, ChainStep};
use crate::ledger::Ledger;
use crate::scope::Scope;
use crate::HarnessError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubagentRole {
    SurfaceMapper,
    AuthWeaver,
    CreativeExplorer,
    VerifierSwarm,
    DeviceOperator,
}

impl SubagentRole {
    pub fn as_str(self) -> &'static str {
        match self {
            SubagentRole::SurfaceMapper => "SurfaceMapper",
            SubagentRole::AuthWeaver => "AuthWeaver",
            SubagentRole::CreativeExplorer => "CreativeExplorer",
            SubagentRole::VerifierSwarm => "VerifierSwarm",
            SubagentRole::DeviceOperator => "DeviceOperator",
        }
    }
}

pub struct SubagentCoordinator {
    ledger: Ledger,
    scope: Scope,
    total_budget: Option<u64>,
    used: Mutex<u64>,
}

impl SubagentCoordinator {
    pub fn new(ledger: Ledger, scope: Scope, max_tokens: Option<u64>) -> Self {
        Self {
            ledger,
            scope,
            total_budget: max_tokens,
            used: Mutex::new(0),
        }
    }

    pub fn scope(&self) -> &Scope {
        &self.scope
    }

    pub fn ledger(&self) -> &Ledger {
        &self.ledger
    }

    async fn record(
        &self,
        role: SubagentRole,
        stage: &str,
        status: &str,
        detail: &str,
        tokens_used: u64,
    ) -> Result<(), HarnessError> {
        self.ledger
            .record_subagent_run(role.as_str(), stage, status, detail, tokens_used)
            .await
    }

    pub async fn begin(
        &self,
        role: SubagentRole,
        stage: &str,
        detail: &str,
    ) -> Result<(), HarnessError> {
        if let Some(violation) = self.scope.time_violation(OffsetDateTime::now_utc()) {
            return Err(HarnessError::Config(format!(
                "subagent authorization policy: {violation}"
            )));
        }
        self.record(role, stage, "running", detail, 0).await
    }

    pub async fn finish(
        &self,
        role: SubagentRole,
        stage: &str,
        status: &str,
        detail: &str,
        requested_tokens: u64,
    ) -> Result<u64, HarnessError> {
        let charged = {
            let mut used = self.used.lock().await;
            let charged = match self.total_budget {
                Some(limit) => requested_tokens.min(limit.saturating_sub(*used)),
                None => requested_tokens,
            };
            *used = used.saturating_add(charged);
            charged
        };
        let final_status = if self.total_budget.is_some() && charged < requested_tokens {
            "budget_halted"
        } else {
            status
        };
        self.record(role, stage, final_status, detail, charged)
            .await?;
        Ok(charged)
    }

    pub async fn tokens_used(&self) -> u64 {
        *self.used.lock().await
    }
}

pub struct CreativeExplorerSubagent {
    coordinator: SubagentCoordinator,
    reasoner: Box<dyn ChainReasoner>,
}

impl CreativeExplorerSubagent {
    pub fn new(coordinator: SubagentCoordinator, reasoner: Box<dyn ChainReasoner>) -> Self {
        Self {
            coordinator,
            reasoner,
        }
    }

    pub fn coordinator(&self) -> &SubagentCoordinator {
        &self.coordinator
    }

    pub async fn explore(
        &self,
        confirmed: &[crate::ledger::LedgerEntry],
    ) -> Result<Vec<ChainStep>, HarnessError> {
        self.coordinator
            .begin(
                SubagentRole::CreativeExplorer,
                "chain_proposal",
                "creative multi-step chain exploration",
            )
            .await?;
        let surface = self.coordinator.ledger().attack_surface().await?;
        let deltas: Vec<String> = surface
            .rejection_deltas
            .into_iter()
            .rev()
            .take(crate::ledger::MAX_REJECTION_DELTAS)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        let steps = self
            .reasoner
            .propose_with_deltas(confirmed, &deltas)
            .await?;
        self.coordinator
            .finish(
                SubagentRole::CreativeExplorer,
                "chain_proposal",
                "success",
                &format!(
                    "{} creative chain steps proposed after {} rejection deltas",
                    steps.len(),
                    deltas.len()
                ),
                0,
            )
            .await?;
        Ok(steps)
    }

    pub async fn recent_rejection_deltas(&self) -> Result<Vec<String>, HarnessError> {
        Ok(self
            .coordinator
            .ledger()
            .attack_surface()
            .await?
            .rejection_deltas
            .into_iter()
            .rev()
            .take(crate::ledger::MAX_REJECTION_DELTAS)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect())
    }
}

pub async fn record_device_action(
    ledger: &Ledger,
    tool: &str,
    target: &str,
    status: &str,
) -> Result<(), HarnessError> {
    ledger
        .record_subagent_run(
            SubagentRole::DeviceOperator.as_str(),
            "custom_tool",
            status,
            &format!("{tool} -> {target}"),
            0,
        )
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn coordinator_records_lifecycle_and_caps_sub_budget() {
        let ledger = Ledger::in_memory().await.expect("ledger");
        let coordinator = SubagentCoordinator::new(
            ledger.clone(),
            Scope::new(vec!["http://127.0.0.1:3000".to_string()]),
            Some(5),
        );
        coordinator
            .begin(
                SubagentRole::CreativeExplorer,
                "creative_plan",
                "testing budget",
            )
            .await
            .expect("begin");
        let charged = coordinator
            .finish(
                SubagentRole::CreativeExplorer,
                "creative_plan",
                "success",
                "proposed chains",
                12,
            )
            .await
            .expect("finish");
        assert_eq!(charged, 5);
        assert_eq!(coordinator.tokens_used().await, 5);
        let runs = ledger.subagent_runs().await.expect("runs");
        assert_eq!(runs.len(), 2);
        assert_eq!(runs[0].status, "running");
        assert_eq!(runs[1].status, "budget_halted");
        assert_eq!(runs[1].tokens_used, 5);
    }
}
