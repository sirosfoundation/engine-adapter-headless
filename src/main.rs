// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! The headless holder's binary: the engine's WMP surface on
//! `HOLDER_LISTEN_ADDR`, the admin/presenter API on `HOLDER_API_ADDR`.

// The workspace's zero-panic discipline, the server binary's own shape.
#![cfg_attr(
    not(test),
    deny(
        clippy::panic,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::unreachable,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing,
        clippy::disallowed_methods
    )
)]

use engine_adapter_headless::Holder;

#[tokio::main]
async fn main() {
    let config = engine_adapter_headless::HolderConfig::from_env();
    let holder = match Holder::assemble(config.clone()).await {
        Ok(holder) => holder,
        Err(err) => {
            eprintln!("headless-holder: the assembly failed: {err}");
            std::process::exit(1);
        }
    };

    // The auto-present responder: off unless HOLDER_AUTO_PRESENT is set.
    // It polls the joined group's mailbox and presents against a
    // presentation-request link an agent sends into the group.
    engine_adapter_headless::responder::spawn(holder.api.clone());

    // The engine's WMP surface (the same axum router the standalone
    // engine serves).
    let wmp_app = engine_adapter_server::transport::router(holder.server.clone());
    let wmp_listener = match tokio::net::TcpListener::bind(&config.listen_addr).await {
        Ok(listener) => listener,
        Err(err) => {
            eprintln!("headless-holder: cannot bind {}: {err}", config.listen_addr);
            std::process::exit(1);
        }
    };
    let wmp_addr = config.listen_addr.clone();
    tokio::spawn(async move {
        if let Err(err) = axum::serve(wmp_listener, wmp_app).await {
            eprintln!("headless-holder: the WMP surface on {wmp_addr} ended: {err}");
        }
    });

    // The admin/presenter API.
    let api_listener = match tokio::net::TcpListener::bind(&config.api_addr).await {
        Ok(listener) => listener,
        Err(err) => {
            eprintln!("headless-holder: cannot bind {}: {err}", config.api_addr);
            std::process::exit(1);
        }
    };
    eprintln!(
        "headless-holder: serving the WMP surface on {} and the admin API on {}",
        config.listen_addr, config.api_addr
    );
    if let Err(err) = axum::serve(api_listener, holder.router).await {
        eprintln!("headless-holder: the admin API ended: {err}");
    }
}
