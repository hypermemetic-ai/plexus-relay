//! Generate the browser stub from the same server that serves a paired device.
use std::io;

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let (client, service) = plexus::pair();
    tokio::spawn(local_relay::echo_server().serve_as(service, plexus::Caller::new("generator")));
    let (conn, driver) = plexus::Connection::new(client, None);
    tokio::spawn(driver);
    let ir = conn
        .call("echo._ir", serde_json::json!({}))
        .await
        .map_err(io::Error::other)?;
    println!("{}", ir.get());
    Ok(())
}
