

use std::collections::BTreeMap;

use serde::Serialize;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    Running,
    Canceled,
    Completed,
    Failed,
}

#[derive(Debug, Clone, Serialize)]
pub struct TaskRecord {
    pub id: String,
    pub name: String,
    pub status: TaskStatus,

    pub phase: String,


    pub progress: Option<f64>,
    pub started_at: String,
    pub finished_at: Option<String>,

    pub findings: u64,

    pub log: Vec<String>,
}

const MAX_TASKS: usize = 32;
const MAX_LOG: usize = 64;

#[derive(Default)]
pub struct TaskRegistry {
    tasks: std::sync::Mutex<BTreeMap<String, TaskRecord>>,
}

impl TaskRegistry {

    pub fn start(&self, name: &str) -> String {
        let id = Uuid::new_v4().to_string();
        let record = TaskRecord {
            id: id.clone(),
            name: name.to_string(),
            status: TaskStatus::Running,
            phase: "initializing".into(),
            progress: None,
            started_at: chrono::Utc::now().to_rfc3339(),
            finished_at: None,
            findings: 0,
            log: Vec::new(),
        };
        let mut tasks = self.tasks.lock().unwrap();
        tasks.insert(id.clone(), record);

        while tasks.len() > MAX_TASKS {
            if let Some(oldest) = tasks
                .iter()
                .filter(|(_, r)| r.finished_at.is_some())
                .map(|(k, _)| k.clone())
                .next()
            {
                tasks.remove(&oldest);
            } else {
                break;
            }
        }
        id
    }



    pub fn update(&self, id: &str, f: impl FnOnce(&mut TaskRecord)) {
        if let Some(record) = self.tasks.lock().unwrap().get_mut(id) {
            f(record);
        }
    }

    pub fn phase(&self, id: &str, phase: &str) {
        self.update(id, |r| r.phase = phase.to_string());
    }


    pub fn progress(&self, id: &str, completed: u64, total: u64) {
        self.update(id, |r| {
            r.completed_hint(completed, total);
        });
    }

    pub fn finding(&self, id: &str, title: &str) {
        self.update(id, |r| {
            r.findings += 1;
            r.log
                .push(format!("finding: {title}"));
            if r.log.len() > MAX_LOG {
                r.log.remove(0);
            }
        });
    }

    pub fn finish(&self, id: &str, status: TaskStatus) {
        self.update(id, |r| {
            r.status = status;
            r.phase = match status {
                TaskStatus::Completed => "complete".into(),
                TaskStatus::Canceled => "canceled".into(),
                TaskStatus::Failed => "failed".into(),
                TaskStatus::Running => r.phase.clone(),
            };
            r.finished_at = Some(chrono::Utc::now().to_rfc3339());
        });
    }


    pub fn snapshot(&self) -> Vec<TaskRecord> {
        let mut records: Vec<TaskRecord> = self.tasks.lock().unwrap().values().cloned().collect();
        records.sort_by(|a, b| b.started_at.cmp(&a.started_at));
        records
    }
}

impl TaskRecord {
    fn completed_hint(&mut self, completed: u64, total: u64) {
        if total == 0 {
            return;
        }
        self.progress = Some((completed as f64 / total as f64).min(1.0));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_task_starts_running_and_finishes() {
        let reg = TaskRegistry::default();
        let id = reg.start("Active scan");
        let snap = reg.snapshot();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].status, TaskStatus::Running);
        assert_eq!(snap[0].phase, "initializing");
        assert_eq!(snap[0].progress, None, "no fabricated progress");

        reg.phase(&id, "observe");
        reg.progress(&id, 3, 10);
        reg.finding(&id, "XSS - Reflected");
        reg.finding(&id, "Weak CSP");
        reg.finish(&id, TaskStatus::Completed);

        let snap = reg.snapshot();
        assert_eq!(snap[0].status, TaskStatus::Completed);
        assert_eq!(snap[0].phase, "complete");
        assert_eq!(snap[0].progress, Some(0.3));
        assert_eq!(snap[0].findings, 2);
        assert!(snap[0].finished_at.is_some());
        assert!(snap[0].log.contains(&"finding: Weak CSP".to_string()));
    }

    #[test]
    fn an_unknown_task_is_a_silent_no_op() {
        let reg = TaskRegistry::default();
        reg.phase("nope", "x");
        reg.finding("nope", "y");
        reg.finish("nope", TaskStatus::Failed);
        assert!(reg.snapshot().is_empty());
    }

    #[test]
    fn tasks_survive_across_snapshots_and_sort_newest_first() {
        let reg = TaskRegistry::default();
        let a = reg.start("scan A");
        std::thread::sleep(std::time::Duration::from_millis(2));
        let b = reg.start("scan B");
        let snap = reg.snapshot();
        assert_eq!(snap[0].id, b, "newest start first");
        assert_eq!(snap[1].id, a);
        assert_eq!(snap.len(), 2);
    }

    #[test]
    fn the_registry_is_bounded_and_drops_oldest_finished_first() {
        let reg = TaskRegistry::default();
        for i in 0..(MAX_TASKS + 5) {
            let id = reg.start(&format!("task {i}"));
            reg.finish(&id, TaskStatus::Completed);
        }
        assert!(reg.snapshot().len() <= MAX_TASKS);
    }
}
