//! Export the interfaces exposed on the same application routes the browser calls.
use plexus::{Caller, Connection};
use serde_json::json;
use simple_relay::{application, store::RelayStore};
use std::{io, path::PathBuf};

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let output = PathBuf::from(std::env::args_os().nth(1).expect("IR output directory"));
    let store = RelayStore::open();
    store
        .accept("generator", "device", "generator-fixture")
        .map_err(|err| io::Error::other(format!("{err:?}")))?;
    application(store)
        .with_listener(move |server| async move {
            let (local, remote) = plexus::pair();
            tokio::spawn(server.serve_as(remote, Caller::new("generator")));
            let (conn, driver) = Connection::new(local, None);
            tokio::spawn(driver);
            for (file, address) in [
                ("simple-relay", "simple_relay._ir"),
                (
                    "outbox",
                    "simple_relay.outbox[user=generator,destination=device]._ir",
                ),
            ] {
                let ir = conn
                    .call(address, json!({}))
                    .await
                    .map_err(io::Error::other)?;
                std::fs::write(output.join(format!("{file}.json")), ir.get())?;
            }
            Ok(())
        })
        .run_async()
        .await
}
