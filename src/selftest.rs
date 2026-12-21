//! `--self-test`: does this binary work on this router?
//!
//! `--version` only proves that the binary loads. A CPU without the instructions it was built for can still crash later,
//! and a kernel can lack packet sockets, so this uses what the relay uses. It's safe on a live router: it sends no
//! frame or ping, changes no port, and writes no status file. It opens its packet sockets on `lo`.

use std::hint::black_box;
use std::io::{self, Write};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Instant, SystemTime};

use crate::cli::parse_duration;
use crate::frame::{EAPOL_GROUP, Eapol, with_tag};
use crate::linux::{Linux, LinuxPort, ip_checksum, open_icmp};
use crate::log::rfc3339;
use crate::sys::System;

/// The binary fits, but it wasn't allowed to open raw sockets. (2 is clap's usage error.)
const NEEDS_CAP_NET_RAW: u8 = 3;

/// The name is printed before the check runs, so a crash shows which one did it.
fn check(name: &str, f: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
    print!("{name}: ");
    io::stdout().flush()?;
    let result = f();
    match &result {
        Ok(()) => println!("ok"),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => println!("skipped, needs CAP_NET_RAW ({e})"),
        Err(e) => println!("FAILED: {e}"),
    }
    result
}

fn expect(ok: bool, what: &str) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(format!("wrong result: {what}")))
    }
}

/// `black_box` keeps the compiler from working these out at build time.
fn cpu() -> io::Result<()> {
    // No FPU, or no SSE2 on x86: these crash.
    let half = parse_duration(black_box("0.5")).map_err(io::Error::other)?;
    expect(half.as_millis() == 500, "float parsing")?;
    let x = black_box(1.5f64) * black_box(3.0) + black_box(0.25);
    expect(
        serde_json::to_string(&x).map_err(io::Error::other)? == "4.75",
        "float maths",
    )?;
    // armv5te atomics jump into a helper page that some ARM kernels leave out.
    let n = AtomicU32::new(1);
    let n = black_box(&n);
    n.fetch_add(2, Ordering::SeqCst);
    let swapped = n.compare_exchange(3, 9, Ordering::SeqCst, Ordering::SeqCst);
    expect(swapped == Ok(3) && n.load(Ordering::SeqCst) == 9, "atomics")?;
    // Byte swaps, rotates, and sign extension are single instructions on MIPS32r2 and missing before it.
    let v = black_box(0x8001_02FEu32);
    expect(v.swap_bytes() == 0xFE02_0180, "byte swap")?;
    expect(v.rotate_right(8) == 0xFE80_0102, "rotate")?;
    expect(i32::from(v as u8 as i8) == -2, "sign extension")?;
    // The relay's own frame code.
    let mut start = vec![0u8; 60];
    start[..6].copy_from_slice(&EAPOL_GROUP.0);
    start[12..16].copy_from_slice(&[0x88, 0x8E, 2, 1]);
    let tagged = with_tag(black_box(&start), Some((0, 3)));
    let parsed = Eapol::parse(&tagged).map_err(|e| io::Error::other(e.to_string()))?;
    expect(
        parsed.tag == Some((0, 3)) && parsed.describe() == "EAPOL start",
        "frame parsing",
    )?;
    expect(
        ip_checksum(black_box(&[8, 0, 0, 0, 0x12, 0x34, 0, 1])) == 0xE5CA,
        "checksum",
    )
}

fn system() -> io::Result<()> {
    let began = Instant::now();
    expect(rfc3339(SystemTime::now()).len() == 24, "clock")?;
    let context = |what: &str, e: io::Error| io::Error::other(format!("{what}: {e}"));
    Linux.default_routes().map_err(|e| context("reading routes", e))?;
    Linux
        .stacked_on("lo")
        .map_err(|e| context("reading /sys/class/net", e))?;
    let _ = black_box(began.elapsed());
    Ok(())
}

fn packet_sockets() -> io::Result<()> {
    // The default socket, then the --vlan-aware one with its kernel filter.
    LinuxPort::open("lo", EAPOL_GROUP, false, false)?;
    LinuxPort::open("lo", EAPOL_GROUP, false, true).map(drop)
}

/// The exit code: 1 if anything failed, 3 if the only trouble was permission, 0 if everything passed.
fn verdict(results: &[io::Result<()>]) -> (u8, &'static str) {
    let mut errors = results.iter().filter_map(|r| r.as_ref().err()).peekable();
    if errors.peek().is_none() {
        (0, "pass")
    } else if errors.all(|e| e.kind() == io::ErrorKind::PermissionDenied) {
        (
            NEEDS_CAP_NET_RAW,
            "pass (unprivileged): this binary fits. Run it as root to test the sockets too",
        )
    } else {
        (1, "fail")
    }
}

pub fn run() -> ExitCode {
    println!("eap-proxy {} ({})", env!("CARGO_PKG_VERSION"), env!("TARGET"));
    let results = [
        check("cpu", cpu),
        check("system", system),
        check("packet sockets", packet_sockets),
        check("ping socket", || open_icmp().map(drop)),
    ];
    let (code, text) = verdict(&results);
    println!("self-test: {text}");
    ExitCode::from(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_checks_pass_here() {
        cpu().unwrap();
    }

    #[test]
    fn verdicts() {
        let denied = || Err(io::Error::from_raw_os_error(libc::EPERM));
        let unsupported = || Err(io::Error::from_raw_os_error(libc::EAFNOSUPPORT));
        assert_eq!(verdict(&[Ok(()), Ok(())]).0, 0);
        assert_eq!(verdict(&[Ok(()), denied(), denied()]).0, 3);
        assert_eq!(verdict(&[Ok(()), unsupported(), denied()]).0, 1);
    }
}
