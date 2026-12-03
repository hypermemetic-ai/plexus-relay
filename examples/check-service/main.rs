//! The loopback stand-in exists only in this explicitly built debug fixture.
#[cfg(debug_assertions)]
mod fixture;

#[cfg(debug_assertions)]
#[tokio::main(flavor = "current_thread")]
async fn main() -> std::io::Result<()> {
    fixture::run().await
}

#[cfg(not(debug_assertions))]
fn main() -> std::io::Result<()> {
    Err(std::io::Error::other(
        "check-service requires a debug build",
    ))
}
