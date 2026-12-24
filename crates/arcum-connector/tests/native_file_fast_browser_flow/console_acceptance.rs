// Opt-in lab evidence only: no authority, native receipt, or slot mutation.
use arcum_control::native_delivery::DeliveryError;
use serde::Serialize;
use std::{
    fs, io,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
    process::Command,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    thread::JoinHandle,
};

const CYCLES: usize = 20;
const GROWTH_CAP: u64 = 64 * 1024 * 1024;
const ABSOLUTE_CAP: u64 = 256 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize)]
struct Storage {
    regular_files: u64,
    apparent_bytes: u64,
    allocated_bytes: u64,
}

fn sample(root: &Path) -> io::Result<Storage> {
    // Named regular files only, no symlink traversal, allocated bytes from
    // Linux st_blocks (512 byte units). This is not engine logical accounting.
    fn walk(path: &Path, result: &mut Storage) -> io::Result<()> {
        let m = fs::symlink_metadata(path)?;
        if m.is_dir() {
            for e in fs::read_dir(path)? {
                walk(&e?.path(), result)?;
            }
        } else if m.is_file() {
            if m.nlink() != 1 {
                return Err(io::Error::other("aliased storage file"));
            }
            result.regular_files = result
                .regular_files
                .checked_add(1)
                .ok_or_else(|| io::Error::other("overflow"))?;
            result.apparent_bytes = result
                .apparent_bytes
                .checked_add(m.len())
                .ok_or_else(|| io::Error::other("overflow"))?;
            result.allocated_bytes = result
                .allocated_bytes
                .checked_add(
                    m.blocks()
                        .checked_mul(512)
                        .ok_or_else(|| io::Error::other("overflow"))?,
                )
                .ok_or_else(|| io::Error::other("overflow"))?;
        }
        Ok(())
    }
    let mut result = Storage::default();
    walk(root, &mut result)?;
    Ok(result)
}

fn within_budget(start: Storage, current: Storage) -> bool {
    [
        (start.apparent_bytes, current.apparent_bytes),
        (start.allocated_bytes, current.allocated_bytes),
    ]
    .into_iter()
    .all(|(a, b)| b <= ABSOLUTE_CAP && b.saturating_sub(a) <= GROWTH_CAP)
}

fn output(cmd: &mut Command) -> String {
    let r = cmd.output().expect("evidence command");
    assert!(r.status.success(), "evidence command failed");
    String::from_utf8(r.stdout).unwrap()
}
fn digest(path: &Path) -> String {
    let s = output(Command::new("sha256sum").arg("--").arg(path));
    let value = s.split_whitespace().next().unwrap().to_owned();
    assert!(value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()));
    value
}

#[derive(Clone)]
pub(super) struct Observer {
    dir: PathBuf,
    db: PathBuf,
    start: Storage,
    next: Arc<AtomicUsize>,
    workers: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl Observer {
    pub(super) fn new(path: &Path, db: &Path, engine: &Path) -> Self {
        let dir = path.join("console-acceptance");
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let revision = output(Command::new("git").args(["rev-parse", "HEAD"]));
        assert!(
            output(Command::new("git").args(["status", "--porcelain", "--untracked-files=no"]))
                .is_empty(),
            "require clean tracked source"
        );
        let start = sample(db).unwrap();
        assert!(
            within_budget(start, start),
            "initial disposable DB exceeds acceptance budget"
        );
        let identity = serde_json::json!({
            "source_revision":revision.trim(),
            "source_tree":output(Command::new("git").args(["rev-parse","HEAD^{tree}"])).trim(),
            "chromium_executable_sha256":digest(&PathBuf::from(std::env::var_os("ARCUM_FILE_BROWSER_CHROMIUM").unwrap())),
            "fixture_executable_sha256":digest(&std::env::current_exe().unwrap()),
            "ssdb_executable_sha256":digest(engine),
            "storage_baseline":start,
            "growth_cap_bytes":GROWTH_CAP,
            "absolute_cap_bytes":ABSOLUTE_CAP,
            "target_cycles":CYCLES,
            "independent_closure":"UNQUALIFIED"
        });
        println!("CONSOLE_ACCEPTANCE_IDENTITY {identity}");
        fs::write(dir.join("identity.json"), identity.to_string()).unwrap();
        Self {
            dir,
            db: db.to_owned(),
            start,
            next: Arc::new(AtomicUsize::new(0)),
            workers: Arc::new(Mutex::new(Vec::new())),
        }
    }
    pub(super) fn reserve(&self) -> Result<usize, DeliveryError> {
        self.next
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < CYCLES).then_some(n + 1)
            })
            .map(|n| n + 1)
            .map_err(|_| DeliveryError::Transport)
    }
    pub(super) fn track(&self, worker: JoinHandle<()>) {
        self.workers.lock().unwrap().push(worker);
    }
    pub(super) fn wait_workers(&self) {
        // All supervisors run concurrently under their own hard deadline;
        // retain and join them so a refused open cannot orphan a lab child.
        for worker in std::mem::take(&mut *self.workers.lock().unwrap()) {
            worker.join().expect("fixture supervisor failed");
        }
    }
    pub(super) fn record(&self, slot: usize, local_exit: bool) {
        let snapshot = sample(&self.db).ok();
        let within = snapshot.is_some_and(|s| within_budget(self.start, s));
        let row = serde_json::json!({"cycle":slot,"local_worker_exit":local_exit,"storage":snapshot,"storage_within_budget":within,"independent_closure":false});
        // Only the supervising process publishes the completed observation.
        // Publish atomically after worker and proof child teardown.
        let tmp = self.dir.join(format!("{slot}.tmp"));
        fs::write(&tmp, row.to_string()).unwrap();
        fs::rename(tmp, self.dir.join(format!("{slot}.json"))).unwrap();
    }
    pub(super) fn finish(&self, jobs: usize, unresolved: usize, browser_ok: bool) {
        let snapshot = sample(&self.db).ok();
        let row = serde_json::json!({"attempted_workers":self.next.load(Ordering::Acquire),"native_jobs":jobs,"unresolved_dispatch_claims":unresolved,"browser_target_met":browser_ok,"storage_final":snapshot,"storage_within_budget":snapshot.is_some_and(|s|within_budget(self.start,s)),"qualified":false,"independent_closure":"UNQUALIFIED"});
        println!("CONSOLE_ACCEPTANCE_FINAL {row}");
    }
}

#[test]
fn storage_budget_and_named_sample() {
    let root = std::env::temp_dir().join(format!("console-metrics-{}", uuid::Uuid::new_v4()));
    fs::create_dir(&root).unwrap();
    fs::write(root.join("named"), [0; 17]).unwrap();
    std::os::unix::fs::symlink(root.join("named"), root.join("link")).unwrap();
    let s = sample(&root).unwrap();
    assert_eq!(s.regular_files, 1);
    assert_eq!(s.apparent_bytes, 17);
    assert!(within_budget(s, s));
    assert!(!within_budget(
        s,
        Storage {
            apparent_bytes: s.apparent_bytes + GROWTH_CAP + 1,
            ..s
        }
    ));
    assert!(!within_budget(
        s,
        Storage {
            allocated_bytes: ABSOLUTE_CAP + 1,
            ..s
        }
    ));
    fs::hard_link(root.join("named"), root.join("alias")).unwrap();
    assert!(sample(&root).is_err());
    fs::remove_dir_all(root).unwrap();
}
