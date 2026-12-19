//! Switching the AT&T gateway's power: off once the WAN has been up for a while, on when the WAN goes down.
//!
//! How to switch it is the user's command, run as `CMD on` or `CMD off`. It runs in the background, so a slow one
//! never holds up the relay, and a failed one is retried.

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crate::{info, warn};

/// Wait this long after a failed command before trying again.
const RETRY: Duration = Duration::from_secs(30);
/// Kill a command that runs longer than this.
const TIMEOUT: Duration = Duration::from_secs(30);
/// How often to look at a running command.
const POLL: Duration = Duration::from_millis(100);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Power {
    On,
    Off,
}

impl Power {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::On => "on",
            Self::Off => "off",
        }
    }
}

/// What a finished command means for the caller.
#[derive(PartialEq, Eq, Debug)]
pub enum Outcome {
    Switched(Power),
    Failed(String),
}

pub struct RouterPower {
    cmd: PathBuf,
    off_after: Duration,
    dry_run: bool,
    up_since: Option<Instant>,
    /// What the last successful command set. Unknown at startup.
    state: Option<Power>,
    running: Option<(Child, Power, Instant)>,
    retry_at: Option<Instant>,
}

impl RouterPower {
    pub fn new(cmd: PathBuf, off_after: Duration, dry_run: bool) -> Self {
        Self {
            cmd,
            off_after,
            dry_run,
            up_since: None,
            state: None,
            running: None,
            retry_at: None,
        }
    }

    pub fn state(&self) -> Option<Power> {
        self.state
    }

    /// The power the gateway should have now, or `None` to leave it alone: the WAN is up, but not for long enough.
    fn wanted(&self, now: Instant) -> Option<Power> {
        match self.up_since {
            None => Some(Power::On),
            Some(t) if now.saturating_duration_since(t) >= self.off_after => Some(Power::Off),
            Some(_) => None,
        }
    }

    /// Take the WAN's state, collect a finished command, and start the next one if it's due.
    pub fn tick(&mut self, wan_up: bool, now: Instant) -> Option<Outcome> {
        self.up_since = if wan_up { self.up_since.or(Some(now)) } else { None };
        if self.running.is_some() {
            let outcome = self.collect(now)?;
            if let Outcome::Failed(_) = outcome {
                self.retry_at = Some(now + RETRY);
            }
            return Some(outcome);
        }
        let want = self.wanted(now).filter(|w| self.state != Some(*w))?;
        if self.retry_at.is_some_and(|t| now < t) {
            return None;
        }
        self.retry_at = None;
        let why = match want {
            Power::On => "WAN down",
            Power::Off => "WAN up long enough",
        };
        let cmd = self.cmd.display();
        if self.dry_run {
            info!("{why}: would run {cmd} {} (dry run)", want.as_str());
            self.state = Some(want);
            return None;
        }
        info!("{why}: turning the AT&T gateway {} ({cmd} {0})", want.as_str());
        match Command::new(&self.cmd).arg(want.as_str()).stdin(Stdio::null()).spawn() {
            Ok(child) => {
                // Whatever the state was, it's in doubt until the command succeeds.
                self.state = None;
                self.running = Some((child, want, now));
                None
            }
            Err(e) => {
                self.retry_at = Some(now + RETRY);
                Some(Outcome::Failed(format!("can't run {cmd}: {e}")))
            }
        }
    }

    fn collect(&mut self, now: Instant) -> Option<Outcome> {
        let (child, want, started) = self.running.as_mut()?;
        let want = *want;
        let failed = |why: String| Outcome::Failed(format!("{} {} {why}", self.cmd.display(), want.as_str()));
        let outcome = match child.try_wait() {
            Ok(Some(status)) if status.success() => {
                self.state = Some(want);
                Outcome::Switched(want)
            }
            Ok(Some(status)) => failed(format!("failed ({status})")),
            Ok(None) if now.saturating_duration_since(*started) < TIMEOUT => return None,
            Ok(None) => {
                if let Err(e) = child.kill().and_then(|()| child.wait()) {
                    warn!("can't kill {}: {e}", self.cmd.display());
                }
                failed(format!("didn't finish in {} s", TIMEOUT.as_secs()))
            }
            Err(e) => failed(format!("can't be waited for: {e}")),
        };
        self.running = None;
        Some(outcome)
    }

    /// How long the main loop may sleep before the next `tick` matters.
    pub fn wait(&self, now: Instant) -> Duration {
        if self.running.is_some() {
            return POLL;
        }
        let off_at = self.up_since.map(|t| t + self.off_after);
        let due = match (self.state, self.wanted(now)) {
            (s, Some(w)) if s == Some(w) => return Duration::MAX,
            (_, Some(_)) => self.retry_at,
            (_, None) => off_at,
        };
        due.map_or(Duration::ZERO, |t| t.saturating_duration_since(now))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OFF_AFTER: Duration = Duration::from_secs(600);

    fn finish(p: &mut RouterPower, up: bool, now: Instant) -> Outcome {
        for _ in 0..500 {
            if let Some(o) = p.tick(up, now) {
                return o;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("the command never finished");
    }

    #[test]
    fn off_after_a_steady_wan_and_on_when_it_drops() {
        let t = Instant::now();
        let mut p = RouterPower::new("true".into(), OFF_AFTER, false);
        assert_eq!(p.tick(true, t), None);
        assert!(p.running.is_none());
        assert_eq!(p.wait(t), OFF_AFTER);
        // A drop restarts the clock, and turns the gateway on.
        let t = t + Duration::from_secs(500);
        assert_eq!(finish(&mut p, false, t), Outcome::Switched(Power::On));
        assert_eq!(p.wait(t), Duration::MAX);
        let t = t + Duration::from_secs(200);
        assert_eq!(p.tick(true, t), None);
        assert!(p.running.is_none());
        let t = t + OFF_AFTER;
        assert_eq!(finish(&mut p, true, t), Outcome::Switched(Power::Off));
        assert_eq!(p.state(), Some(Power::Off));
        // Nothing more to do while it stays up.
        assert_eq!(p.tick(true, t + OFF_AFTER), None);
        assert!(p.running.is_none());
    }

    #[test]
    fn failures_are_retried_later() {
        let t = Instant::now();
        let mut p = RouterPower::new("false".into(), OFF_AFTER, false);
        assert!(matches!(finish(&mut p, false, t), Outcome::Failed(_)));
        assert_eq!(p.tick(false, t), None);
        assert!(p.running.is_none());
        assert_eq!(p.wait(t), RETRY);
        assert!(matches!(finish(&mut p, false, t + RETRY), Outcome::Failed(_)));
        let mut p = RouterPower::new("/nonexistent".into(), OFF_AFTER, false);
        assert!(matches!(p.tick(false, t), Some(Outcome::Failed(_))));
    }

    #[test]
    fn dry_run_runs_nothing() {
        let t = Instant::now();
        let mut p = RouterPower::new("/nonexistent".into(), OFF_AFTER, true);
        assert_eq!(p.tick(false, t), None);
        assert_eq!(p.state(), Some(Power::On));
    }
}
