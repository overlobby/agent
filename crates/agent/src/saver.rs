//! Writes state files on a thread of its own, one after another. A write
//! waits for the disk, which can take longer than a link may stay silent, so
//! the event loop must not wait with it.

use std::sync::mpsc;
use std::thread::JoinHandle;

type Job = Box<dyn FnOnce() + Send>;

pub struct Saver(Option<(mpsc::Sender<Job>, JoinHandle<()>)>);

impl Saver {
    pub fn new() -> Self {
        let (tx, rx) = mpsc::channel::<Job>();
        let thread = std::thread::Builder::new().name("overlobby-save".into()).spawn(move || rx.into_iter().for_each(|job| job()));
        Self(thread.ok().map(|t| (tx, t)))
    }

    pub fn run(&self, job: impl FnOnce() + Send + 'static) {
        match &self.0 {
            Some((tx, _)) => drop(tx.send(Box::new(job))),
            None => job(),
        }
    }

    /// Waits until everything is written.
    pub fn finish(&mut self) {
        if let Some((tx, thread)) = self.0.take() {
            drop(tx);
            let _ = thread.join();
        }
    }
}
