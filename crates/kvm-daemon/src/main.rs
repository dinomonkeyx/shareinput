//! Headless boot-time LAN KVM daemon executable (`kvm-daemon`).
//! Runs as a Windows Service (`--service`) or Linux `systemd` unit.

use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use tracing::error;

#[cfg(windows)]
const SERVICE_NAME: &str = "ShareInputDaemon";

#[cfg(windows)]
windows_service::define_windows_service!(ffi_service_main, windows_service_main);

#[cfg(windows)]
fn windows_service_main(_args: Vec<std::ffi::OsString>) {
    use std::sync::atomic::Ordering;
    use std::time::Duration;
    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};

    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_for_handler = Arc::clone(&stop_flag);

    let status_handle = match service_control_handler::register(SERVICE_NAME, move |event| {
        match event {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                stop_for_handler.store(true, Ordering::Release);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    }) {
        Ok(h) => h,
        Err(err) => {
            error!(?err, "failed to register windows service control handler");
            return;
        }
    };

    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Running,
        controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    });

    if let Err(err) = kvm_daemon::run_daemon(stop_flag) {
        error!(?err, "daemon exited with error");
    }

    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    });
}

fn main() {
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    let startup_cfg = kvm_daemon::config::load_config();
    let initial_filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        let lvl = if startup_cfg.logging_enabled {
            startup_cfg.log_level.as_str()
        } else {
            "off"
        };
        kvm_daemon::log_buffer::build_env_filter(lvl)
    });
    let (filter_layer, reload_handle) = tracing_subscriber::reload::Layer::new(initial_filter);
    kvm_daemon::log_buffer::register_filter_reload_handle(reload_handle);
    tracing_subscriber::registry()
        .with(filter_layer)
        .with(tracing_subscriber::fmt::layer().with_file(true).with_line_number(true).with_thread_names(true))
        .with(kvm_daemon::log_buffer::InAppLogLayer)
        .init();

    #[cfg(windows)]
    {
        if std::env::args().any(|a| a == "--service") {
            if let Err(err) =
                windows_service::service_dispatcher::start(SERVICE_NAME, ffi_service_main)
            {
                error!(?err, "failed to start windows service dispatcher");
            }
            return;
        }
    }

    let stop_flag = Arc::new(AtomicBool::new(false));
    if let Err(err) = kvm_daemon::run_daemon(stop_flag) {
        error!(?err, "daemon exited with error");
    }
}
