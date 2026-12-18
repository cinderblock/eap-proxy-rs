//! Logging to stderr: one line per event.
//!
//! Text lines carry a syslog priority prefix (`<4>`) under journald, which reads it from a service's stderr, and a
//! timestamp otherwise. JSON lines carry `ts`, `level`, and `msg`.

use std::io::Write;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, clap::ValueEnum)]
pub enum Level {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

impl Level {
    fn priority(self) -> u8 {
        match self {
            Self::Error => 3,
            Self::Warn => 4,
            Self::Info => 6,
            Self::Debug | Self::Trace => 7,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }

    pub fn shifted(self, by: i8) -> Self {
        let all = [Self::Error, Self::Warn, Self::Info, Self::Debug, Self::Trace];
        let at = all.iter().position(|&l| l == self).unwrap_or(2) as i8;
        all[(at + by).clamp(0, 4) as usize]
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, clap::ValueEnum)]
pub enum Format {
    Text,
    Json,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, clap::ValueEnum)]
pub enum Timestamps {
    /// Off under journald (it adds its own), on otherwise.
    Auto,
    Always,
    Never,
}

struct Config {
    level: Level,
    format: Format,
    journal: bool,
    timestamps: bool,
}

static CONFIG: OnceLock<Config> = OnceLock::new();

pub fn init(level: Level, format: Format, timestamps: Timestamps) {
    let journal = stderr_is_journal();
    let timestamps = match timestamps {
        Timestamps::Auto => !journal,
        Timestamps::Always => true,
        Timestamps::Never => false,
    };
    let _ = CONFIG.set(Config {
        level,
        format,
        journal,
        timestamps,
    });
}

/// systemd sets JOURNAL_STREAM to the device and inode of the stream it connected; it only applies if stderr is still
/// that stream (not redirected to a file by a wrapper).
fn stderr_is_journal() -> bool {
    let Some((dev, ino)) = std::env::var("JOURNAL_STREAM").ok().and_then(|v| {
        let (d, i) = v.split_once(':')?;
        Some((d.parse::<u64>().ok()?, i.parse::<u64>().ok()?))
    }) else {
        return false;
    };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(2, &mut st) } != 0 {
        return false;
    }
    st.st_dev as u64 == dev && st.st_ino as u64 == ino
}

pub fn enabled(level: Level) -> bool {
    CONFIG.get().map_or(level <= Level::Info, |c| level <= c.level)
}

/// RFC 3339 UTC with milliseconds, without a date library.
pub fn rfc3339(t: SystemTime) -> String {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs() as i64;
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60,
        d.subsec_millis()
    )
}

pub fn write(level: Level, msg: &str) {
    if !enabled(level) {
        return;
    }
    let Some(c) = CONFIG.get() else {
        eprintln!("{msg}");
        return;
    };
    let line = match c.format {
        Format::Json => {
            let mut obj = serde_json::Map::new();
            if c.timestamps {
                obj.insert("ts".into(), rfc3339(SystemTime::now()).into());
            }
            obj.insert("level".into(), level.name().into());
            obj.insert("msg".into(), msg.into());
            serde_json::Value::Object(obj).to_string()
        }
        Format::Text => {
            let mut s = String::new();
            if c.journal {
                s.push_str(&format!("<{}>", level.priority()));
            }
            if c.timestamps {
                s.push_str(&format!("[{}] ", rfc3339(SystemTime::now())));
            }
            s.push_str(msg);
            s
        }
    };
    // A failed write to stderr has nowhere to be reported.
    let _ = writeln!(std::io::stderr().lock(), "{line}");
}

#[macro_export]
macro_rules! error { ($($t:tt)*) => { $crate::log::write($crate::log::Level::Error, &format!($($t)*)) } }
#[macro_export]
macro_rules! warn { ($($t:tt)*) => { $crate::log::write($crate::log::Level::Warn, &format!($($t)*)) } }
#[macro_export]
macro_rules! info { ($($t:tt)*) => { $crate::log::write($crate::log::Level::Info, &format!($($t)*)) } }
#[macro_export]
macro_rules! debug { ($($t:tt)*) => { $crate::log::write($crate::log::Level::Debug, &format!($($t)*)) } }
#[macro_export]
macro_rules! trace { ($($t:tt)*) => { $crate::log::write($crate::log::Level::Trace, &format!($($t)*)) } }

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn formats_utc() {
        assert_eq!(rfc3339(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
        let t = UNIX_EPOCH + Duration::from_millis(1_797_403_525_010);
        assert_eq!(rfc3339(t), "2026-12-16T06:45:25.010Z");
    }

    #[test]
    fn shifts_levels() {
        assert_eq!(Level::Info.shifted(1), Level::Debug);
        assert_eq!(Level::Info.shifted(-5), Level::Error);
        assert_eq!(Level::Debug.shifted(9), Level::Trace);
    }
}
