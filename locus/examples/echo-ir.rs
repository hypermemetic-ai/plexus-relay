//! Export the IR of a mount from the server that serves a paired device.
use std::io;

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    // Allow Axon to inspect the same schema without a paired device or a display.
    if std::env::args().nth(1).as_deref() == Some("--stdio") {
        return plexus_locus::paired_server(Default::default())
            .serve_as(plexus::stdio::stdio(), plexus::Caller::new("generator"))
            .await;
    }
    let (client, service) = plexus::pair();
    tokio::spawn(
        plexus_locus::paired_server(Default::default())
            .serve_as(service, plexus::Caller::new("generator")),
    );
    let (conn, driver) = plexus::Connection::new(client, None);
    tokio::spawn(driver);
    let mount = std::env::args().nth(1).unwrap_or_else(|| "echo".into());
    let ir = conn
        .call(&format!("{mount}._ir"), serde_json::json!({}))
        .await
        .map_err(io::Error::other)?;
    println!("{}", ir.get());
    Ok(())
}
