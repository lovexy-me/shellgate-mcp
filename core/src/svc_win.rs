//! `--service`: run as a Windows service (registered by the install playbook's SetupComplete.cmd),
//! so the installed system comes up with the same exe and config, no window, before anyone logs on.

use std::sync::OnceLock;
use windows_sys::Win32::System::Services::*;

static RUN: OnceLock<fn()> = OnceLock::new();
static mut STATUS: SERVICE_STATUS_HANDLE = std::ptr::null_mut();

fn report(state: u32) {
    let st = SERVICE_STATUS { dwServiceType: SERVICE_WIN32_OWN_PROCESS, dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING { SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN } else { 0 },
        dwWin32ExitCode: 0, dwServiceSpecificExitCode: 0, dwCheckPoint: 0, dwWaitHint: 0 };
    unsafe { SetServiceStatus(STATUS, &st); }
}

unsafe extern "system" fn handler(ctrl: u32) {
    if ctrl == SERVICE_CONTROL_STOP || ctrl == SERVICE_CONTROL_SHUTDOWN {
        report(SERVICE_STOPPED);
        std::process::exit(0);
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut windows_sys::core::PWSTR) {
    let name: Vec<u16> = "shellgate\0".encode_utf16().collect();
    STATUS = RegisterServiceCtrlHandlerW(name.as_ptr(), Some(handler));
    report(SERVICE_RUNNING);
    if let Some(f) = RUN.get() { f(); }
    report(SERVICE_STOPPED);
}

/// Hand the process to the service control manager; `run` is the normal server.
/// Returns false when not started by the SCM (then the caller just runs normally).
pub fn dispatch(run: fn()) -> bool {
    let _ = RUN.set(run);
    let mut name: Vec<u16> = "shellgate\0".encode_utf16().collect();
    let table = [SERVICE_TABLE_ENTRYW { lpServiceName: name.as_mut_ptr(), lpServiceProc: Some(service_main) },
                 SERVICE_TABLE_ENTRYW { lpServiceName: std::ptr::null_mut(), lpServiceProc: None }];
    unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) != 0 }
}
